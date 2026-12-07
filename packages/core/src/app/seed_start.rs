//! The seed refresh at a relay's start: the list of seeds is fetched ONCE, in the background, and
//! never waited for.
//!
//! A release lists its seeds, and the node boots from them. The fetch of the project's seed list
//! ([`crate::seed_refresh`]) may add hints to them; it never changes or removes a seed. Whatever
//! goes wrong with it (no connection, no answer, a reply that is refused) is one line at debug
//! level and nothing else: the node's start does not wait for the fetch, does not stop for it and
//! does not slow down for it, so a failed fetch falls back silently to the release's seeds.
//!
//! The fetch runs as a task of its own that [`SeedRefresh::stop`] ends with the relay. The
//! stream the fetch runs on comes from a [`Connect`], the seam the tests use.

use std::sync::Arc;

use heartwood_p2p::P2pOptions;
use heartwood_p2p::devnet::is_devnet_network;
use tokio::task::JoinHandle;

use super::relay::Monitor;
use super::transport::KnownIds;
use crate::seed_refresh::{self, Connect, add_hints, fetch_with};

/// The address of the project's seed list.
pub const SEED_LIST_URL: &str = "https://iceroot.com/seeds.json";

/// Whether a node of the network `network` with `options` fetches the seed list: a development
/// network fetches nothing from the web, and a node that does not discover peers does not look
/// for seeds either.
pub fn wanted(network: &str, options: &P2pOptions) -> bool {
    !is_devnet_network(network) && !options.skip_discovery && !options.disable_discovery
}

/// The fetch, running or done.
pub struct SeedRefresh {
    task: JoinHandle<()>,
}

impl SeedRefresh {
    /// Start the fetch of `url` over `connect`, once, in the background. The hints it brings are
    /// added to the monitor's seeds (and accepted as seeds are); a failure ends the task after
    /// one debug line.
    pub fn start(
        monitor: Arc<Monitor>,
        known: Arc<KnownIds>,
        connect: Connect,
        url: String,
    ) -> SeedRefresh {
        let task = tokio::spawn(async move {
            match fetch_with(&connect, &url).await {
                Ok(hints) => {
                    let added = monitor
                        .extend_seeds(|seeds| add_hints(seeds, &known, &hints))
                        .await;
                    heartwood_kernel::debug!("The seed list added {added} seeds");
                }
                Err(error) => {
                    heartwood_kernel::debug!("The seed list could not be fetched: {error}");
                }
            }
        });
        SeedRefresh { task }
    }

    /// Whether the fetch has ended.
    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }

    /// End the fetch if it is still running, and wait for it.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// The fetch of a relay's start, as `launch` makes it: none where it is not wanted, and none (one
/// debug line) where the web client cannot be made.
pub fn begin(
    network: &str,
    options: &P2pOptions,
    monitor: Arc<Monitor>,
    known: Arc<KnownIds>,
) -> Option<SeedRefresh> {
    if !wanted(network, options) {
        return None;
    }
    match seed_refresh::web::connect() {
        Ok(connect) => Some(SeedRefresh::start(
            monitor,
            known,
            connect,
            SEED_LIST_URL.to_owned(),
        )),
        Err(error) => {
            heartwood_kernel::debug!("The seed list could not be fetched: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_development_network_and_a_node_without_discovery_fetch_nothing() {
        let options = P2pOptions::default();
        assert!(wanted("mainnet", &options));
        assert!(wanted("testnet", &options));
        assert!(!wanted("devnet", &options));
        assert!(!wanted("devnet-two", &options));
        let skipping = P2pOptions {
            skip_discovery: true,
            ..P2pOptions::default()
        };
        assert!(!wanted("mainnet", &skipping));
        let disabled = P2pOptions {
            disable_discovery: true,
            ..P2pOptions::default()
        };
        assert!(!wanted("mainnet", &disabled));
    }
}
