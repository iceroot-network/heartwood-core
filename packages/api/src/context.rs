//! What the routes read: the node's identity, the committed view of the chain, the state at the
//! tip, the pool, the submission path and the peers, as read-only handles ([`crate::views`]).
//! A context is built once by `heartwood-core` over the node handle; the tests build one over
//! in-memory views, so the routes run without a node thread.

use std::sync::Arc;

use heartwood_crypto::{Milestones, Network};
use heartwood_kernel::Clock;

use crate::server::ApiConfig;
use crate::views::{ChainView, NetworkView, PoolView, StateView, Submitter};

/// The context every handler receives.
pub struct ApiContext {
    /// The API's options.
    pub config: ApiConfig,
    /// The network this node serves (`network.json`).
    pub network: Arc<Network>,
    /// The milestones, for the values in force at a height.
    pub milestones: Arc<Milestones>,
    /// The software version the node reports.
    pub software_version: String,
    /// The committed view of the chain.
    pub chain: Arc<dyn ChainView>,
    /// The state at the tip.
    pub state: Arc<dyn StateView>,
    /// The pool, read.
    pub pool: Arc<dyn PoolView>,
    /// The path of a submission to the pool.
    pub submitter: Arc<dyn Submitter>,
    /// The peers and the sync status.
    pub peers: Arc<dyn NetworkView>,
    /// The clock the rate limit reads.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ApiContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiContext")
            .field("config", &self.config)
            .field("network", &self.network.name)
            .finish_non_exhaustive()
    }
}
