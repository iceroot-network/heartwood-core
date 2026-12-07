//! The seeds of the fuzz target `header_fields_decode`, stored in `fuzz/seeds/header_fields_decode`:
//! sixteen headers of the forger's production builder (half by slot with the fields lifted, half
//! by height with the fields zero) and six blocks of the forger on a chain by slot. A test here
//! reads them back with the production decoder. Set `HEARTWOOD_WRITE_SEEDS=1` to write them.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "support/header_kit.rs"]
mod header_kit;
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use std::path::PathBuf;

use header_kit::{Kit, Rng, Scheme, header_of_case};
use heartwood_crypto::blocks::{decode_block_head, decode_header, encode_header};
use lifted_chain::{World, first_start_service, hold_all};

fn only_v1(version: u8, _: u32) -> bool {
    version == 1
}

/// The directory of the stored seeds.
fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/header_fields_decode")
}

/// The seed headers, by name: sixteen of the builder, half by slot and half by height, the first
/// eight at the edges of the height.
fn seed_headers() -> Vec<(String, Vec<u8>)> {
    let kit = Kit::new();
    let mut rng = Rng(0x5EED_0F06);
    (0..16)
        .map(|n| {
            let scheme = if n % 2 == 0 {
                Scheme::BySlot
            } else {
                Scheme::ByHeight
            };
            let header = header_of_case(&kit, &mut rng, scheme, n < 8);
            let name = format!(
                "header-{n:02}-{}.bin",
                if n % 2 == 0 { "slot" } else { "height" }
            );
            (name, encode_header(&header).unwrap())
        })
        .collect()
}

/// The stored header seeds are headers of the production builder: each is read by the decoder
/// and written back to the same bytes, the ones by slot carry the three fields and the ones by
/// height carry none. The transactions of the builder are signed by a network whose keys are
/// drawn at random, so the headers are stored once, not rebuilt and compared; with
/// `HEARTWOOD_WRITE_SEEDS=1` the test writes a new set first.
#[test]
fn the_stored_seed_headers_are_headers_of_the_builder_that_read_back() {
    let dir = seed_dir();
    let seeds = seed_headers();
    if std::env::var_os("HEARTWOOD_WRITE_SEEDS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in &seeds {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
    }
    for (name, _) in &seeds {
        let stored = std::fs::read(dir.join(name))
            .unwrap_or_else(|error| panic!("{name}: {error} (HEARTWOOD_WRITE_SEEDS=1 writes it)"));
        let header =
            decode_header(&stored, only_v1, true).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(encode_header(&header).unwrap(), stored, "{name}");
        assert_eq!(
            header.finality_fields_are_zero(),
            name.ends_with("height.bin"),
            "{name}"
        );
    }
}

/// The stored seed blocks are blocks of the forger on a chain by slot with the fields lifted, and
/// each block's head reads. They are signed with hedged signatures, so they are stored once and not
/// rebuilt; `HEARTWOOD_WRITE_SEEDS=1` writes a new set.
#[tokio::test]
async fn the_stored_seed_blocks_are_forger_blocks_whose_heads_read() {
    let dir = seed_dir();
    if std::env::var_os("HEARTWOOD_WRITE_SEEDS").is_some() {
        let world = World::new(true);
        let scratch = common::Scratch::new("fin-seed-blocks");
        let service = first_start_service(
            &world.net,
            &world.relay,
            &world.clock,
            &scratch,
            hold_all(&world.net, None),
        );
        for slot in 1..=6_u32 {
            let pool = world.transfer(slot as usize % 3, 1_000 + u128::from(slot));
            world.relay.set_pool(&[pool]);
            world.forged(&service, slot).await;
        }
        std::fs::create_dir_all(&dir).unwrap();
        for (n, bytes) in world.relay.posted().iter().enumerate() {
            std::fs::write(dir.join(format!("block-{n:02}.bin")), bytes).unwrap();
        }
    }
    let mut blocks = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("block-") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let head =
            decode_block_head(&bytes, only_v1, true).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        // By slot with the fields lifted: every block above the genesis block carries them.
        assert!(!head.header.finality_fields_are_zero(), "{name}");
        blocks += 1;
    }
    assert_eq!(blocks, 6, "six stored seed blocks");
}
