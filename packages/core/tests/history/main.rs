//! Signed history across the processor, primary, derived index and restart.
mod asset_cases;
mod chain;
mod codec;
#[path = "../../../blockchain/tests/common/mod.rs"]
mod common;
mod index_check;
mod maker;
mod recovery;
mod refresh;
mod runtime;

use heartwood_blockchain::sealing::Stage;
use heartwood_crypto::blocks::{Block, decode_block};
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn decode(bytes: &[u8]) -> Block<'_> {
    decode_block(bytes, |v, _| v == 1, true).unwrap()
}

fn stage(net: &common::Net) -> Stage {
    Stage::new(net, &net.pinned, &net.genesis.bytes).unwrap()
}

fn push(
    stage: &mut Stage,
    net: &common::Net,
    previous: &[Vec<u8>],
    bytes: &[u8],
    sealed: bool,
) -> Result<(), String> {
    stage
        .push(net, bytes, sealed, &|h| {
            Ok(recovery::lifted::producer_in(net, previous, h))
        })
        .map(|_| ())
}

mod start;
