//! Test support, behind the `difftest` feature: a scripted mock peer that speaks nes through the
//! wire crate, for the client's tests. A release build never has it.
//!
//! The served-chain fake that drives a node's controllers and the client over real TLS is not
//! here: it needs the signing helpers of the tests (`tests/chain_support`), which a library
//! cannot take without a dependency of its own.

pub mod mock_peer;
#[cfg(feature = "node")]
pub mod server;

pub use self::mock_peer::{Answer, MockPeer, MockPeerError, Reply, Script, ServedChain, upgrade};
