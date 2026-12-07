//! Tells the compiler which of the public test network's data files are in `networks/testnet/`, so
//! that `src/config/embedded.rs` includes exactly those and a tree without them builds. The
//! script reads no file and writes none: it only names the `cfg`s (`embedded_testnet` for
//! `network.json` with `milestones.json`, `embedded_testnet_checkpoint` for `checkpoint.json`,
//! `embedded_testnet_peers` for `peers.json`), so nothing about the build host enters the binary.

use std::path::Path;

fn main() {
    let dir = Path::new("networks/testnet");
    // The directory is watched whole: a file appearing in it, or changing, runs this again.
    println!("cargo::rerun-if-changed={}", dir.display());
    let has = |file: &str| dir.join(file).is_file();
    let (network, milestones) = (has("network.json"), has("milestones.json"));
    let (checkpoint, peers) = (has("checkpoint.json"), has("peers.json"));
    if network != milestones || ((checkpoint || peers) && !network) {
        panic!(
            "networks/testnet holds part of a network: network.json and milestones.json go \
             together, and checkpoint.json and peers.json only with them"
        );
    }
    for (name, on) in [
        ("embedded_testnet", network),
        ("embedded_testnet_checkpoint", checkpoint),
        ("embedded_testnet_peers", peers),
    ] {
        println!("cargo::rustc-check-cfg=cfg({name})");
        if on {
            println!("cargo::rustc-cfg={name}");
        }
    }
}
