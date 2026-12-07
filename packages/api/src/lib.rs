//! `heartwood-api`: the node API v2 of Heartwood Core, in the style of Mesh
//! (`docs/spec/api.md`), not compatible with it.
//!
//! Every route is an HTTP `POST` of a JSON object that names the network, under the base path
//! `/api`; the answers are Mesh-style objects and the errors are Mesh's `Error` with the stable
//! codes of the specification. The history readers belong to the indexer.
//!
//! - [`context`]: [`ApiContext`], what the routes read, through the traits of [`views`].
//! - [`server`]: [`ApiConfig`], the axum [`server::router`] and [`server::start`].
//! - [`seam`]: the router called with a request and an answer as plain values.
//! - [`routes`]: the route table and the dispatch; [`controllers`]: one function per route.
//! - [`request`]: reading a request (fields, paging, identifiers); [`response`]: the shared
//!   models, the stamp and [`response::Reply`]; [`text`]: the text forms.
//! - [`edge`] and [`plugins`]: the content type, body limit and rate limit.
//! - [`render`]: the `Transaction` and `Block` models and the operations of a transaction;
//!   [`items`]: the objects inside a request's lists.
//! - [`errors`]: [`ApiError`], the error answer, and [`ServeError`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

#[cfg(test)]
mod ac_tests;
pub mod context;
pub mod controllers;
pub mod edge;
pub mod errors;
pub mod facts;
pub mod items;
pub mod limits;
#[cfg(test)]
mod no_seedbed_tests;
pub mod plugins;
pub mod render;
pub mod request;
pub mod response;
pub mod routes;
pub mod seam;
pub mod server;
#[cfg(test)]
pub(crate) mod testkit;
pub mod text;
pub mod views;

use std::sync::Arc;

use heartwood_kernel::errors::BootError;
use heartwood_kernel::lifecycle::Component;

pub use crate::context::ApiContext;
pub use crate::errors::{ApiError, ServeError};
pub use crate::limits::EdgeLimits;
pub use crate::server::{ApiConfig, RateLimitConfig, ServerHandle};

/// The API component: the server of [`ApiContext`], on a runtime of its own.
///
/// A failure to serve (the address taken, HTTPS asked for) stops the relay; the relay's profile may
/// still leave the API out, or the options turn it off ([`Component::enabled`]).
pub struct Api {
    context: Arc<ApiContext>,
    runtime: tokio::runtime::Handle,
    server: Option<ServerHandle>,
}

impl Api {
    /// The API of `context`, to be served on `runtime` (a runtime of its own, which the node's
    /// binary builds).
    pub fn new(context: Arc<ApiContext>, runtime: tokio::runtime::Handle) -> Api {
        Api {
            context,
            runtime,
            server: None,
        }
    }

    /// The log line of the server's `event` (`started`, `stopped`).
    fn log(&self, event: &str) {
        let address = self.context.config.address;
        heartwood_kernel::info!("Public API (HTTP) Server {event} at http://{address}");
    }
}

impl Component for Api {
    const PACKAGE: &'static str = "heartwood-api";
    const REQUIRED: bool = true;

    fn enabled(&self) -> bool {
        self.context.config.enabled
    }

    async fn boot(&mut self) -> Result<(), BootError> {
        match server::start(Arc::clone(&self.context), &self.runtime) {
            Ok(server) => self.server = Some(server),
            Err(error) => {
                heartwood_kernel::error!("Failed to start Public API (HTTP) Server!");
                let (package, reason) = (Self::PACKAGE, error.to_string());
                return Err(BootError { package, reason });
            }
        }
        self.log("started");
        Ok(())
    }

    async fn dispose(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop().await;
            self.log("stopped");
        }
    }
}
