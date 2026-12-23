//! `heartwood checkpoint show|verify` (docs/finality.md section 14.1): the release checkpoint of a
//! network and a relay's stored chain against it.
//!
//! The chain is legal: forged by the production builders on one genesis and signed with the
//! producers' valid keys, and stored by the blockchain crate's own node. Every checkpoint is a
//! plain configuration value: the height and the real id of a block of the stored chain, or the
//! id of a block of another legal chain of the same genesis.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;

use std::ffi::OsString;
use std::sync::Arc;

use common::lifted::{branch, milestones, prefix, spawn_node, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::IncomingBlock;
use heartwood_core::commands::checkpoint::{self, CheckpointCommand, ShowFlags, Verdict};
use heartwood_core::commands::{Command, parse};
use heartwood_crypto::Checkpoint;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;
use heartwood_primitives::hex;

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// A store that holds a prefix to height 6 and branch X to height 11; the blocks of X and of
/// branch Y (another legal chain of the same prefix, from height 7).
fn stored(scratch: &Scratch) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (common, state, last_own) = prefix(&net, 1..6);
    let skipped = state.round().order()[2];
    let (x, _) = branch(&net, (&state, &last_own), 6, 5, |_| true);
    let (y, _) = branch(&net, (&state, &last_own), 6, 5, |producer| {
        *producer != skipped
    });
    let node = spawn_node(&net, scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in common.iter().chain(&x) {
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    wait_height(&node.handle(), 11);
    node.stop().expect("a clean stop");
    (x, y)
}

fn at(height: u32, block_id: BlockId) -> Checkpoint {
    Checkpoint {
        height,
        block_id,
        finalized_height: height,
    }
}

#[test]
fn verify_answers_match_not_reached_and_mismatch_with_their_exit_codes() {
    let scratch = Scratch::new("checkpoint-verify");
    let (x, y) = stored(&scratch);
    let settings = scratch.settings();

    let matched = checkpoint::verify(&settings, &at(8, id_of(&x[1]))).expect("a verdict");
    assert_eq!(matched, Verdict::Match { height: 8 });
    assert_eq!(
        (matched.line().as_str(), matched.status()),
        ("match at height 8", 0)
    );

    let ahead = checkpoint::verify(&settings, &at(12, id_of(&y[4]))).expect("a verdict");
    assert_eq!(
        ahead,
        Verdict::NotReached {
            tip: 11,
            height: 12
        }
    );
    assert_eq!(
        (ahead.line().as_str(), ahead.status()),
        ("not reached: tip 11 below 12", 0)
    );

    // Branch Y's block at height 8: the stored chain holds X's.
    let (stored, expected) = (id_of(&x[1]), id_of(&y[1]));
    let differs = checkpoint::verify(&settings, &at(8, expected)).expect("a verdict");
    assert_eq!(
        differs,
        Verdict::Mismatch {
            height: 8,
            stored,
            expected
        }
    );
    assert_eq!(
        differs.line(),
        format!(
            "mismatch at height 8: stored {}, checkpoint {}",
            hex::encode(stored.as_bytes()),
            hex::encode(expected.as_bytes())
        )
    );
    assert_eq!(differs.status(), 1);

    // No store: an error (exit 2), and nothing is created.
    let empty = Scratch::new("checkpoint-verify-none");
    let refused = checkpoint::verify(&empty.settings(), &at(8, stored)).expect_err("no store");
    assert!(refused.contains("there is no store"), "{refused}");
    assert!(!empty.settings().path.exists());
}

#[test]
fn show_prints_the_embedded_and_the_file_checkpoint() {
    // The embedded test profile carries one in the release.
    let dir = Scratch::new("checkpoint-show-embedded");
    let found = checkpoint::read("embedded-test", &dir.dir).expect("read");
    let (release, source) = found.clone().expect("the profile's checkpoint");
    assert_eq!((release.height, source.as_str()), (2, "embedded"));
    let text = checkpoint::shown(found.as_ref(), false);
    assert!(text.starts_with("height 2\nblockId "), "{text}");
    assert!(text.ends_with("\nsource embedded"), "{text}");

    // A development network reads its directory's file, and names it.
    let dir = Scratch::new("checkpoint-show-devnet");
    assert_eq!(checkpoint::read("devnet", &dir.dir).expect("read"), None);
    assert_eq!(checkpoint::shown(None, false), "no checkpoint");
    assert_eq!(checkpoint::shown(None, true), r#"{"checkpoint":null}"#);
    let id = "cd".repeat(32);
    std::fs::create_dir_all(&dir.dir).expect("the directory");
    let file = dir.dir.join("checkpoint.json");
    let text = format!(r#"{{"height": 30, "blockId": "{id}", "finalizedHeight": 41}}"#);
    std::fs::write(&file, text).expect("written");
    let found = checkpoint::read("devnet", &dir.dir).expect("read");
    let json: serde_json::Value =
        serde_json::from_str(&checkpoint::shown(found.as_ref(), true)).expect("JSON");
    assert_eq!(
        json,
        serde_json::json!({
            "height": 30,
            "blockId": id,
            "finalizedHeight": 41,
            "source": file.display().to_string(),
        })
    );
    // A file the strict reader refuses is named.
    std::fs::write(&file, r#"{"height": 1}"#).expect("written");
    let refused = checkpoint::read("devnet", &dir.dir).expect_err("refused");
    assert!(refused.contains("checkpoint.json"), "{refused}");
}

#[test]
fn checkpoint_and_snapshot_discover_only_a_single_complete_network() {
    use heartwood_cli::instance::CRYPTO_FILES;
    use std::fs;

    let scratch = Scratch::new("checkpoint-discovery");
    let home = &scratch.dir;
    fs::create_dir_all(home).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(args)
            .current_dir(home)
            .env_clear()
            .env("HOME", home)
            .env("TMPDIR", home)
            .output()
            .unwrap()
    };
    let show = ["checkpoint", "show", "--json"];
    let snapshot = ["snapshot", "rollback", "--height", "101"];
    let needs_network = || {
        for args in [&show[..], &snapshot[..]] {
            let out = run(args);
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && error.contains("--network"),
                "{args:?} {error}"
            );
        }
    };
    let root = home.join(".config/heartwood");
    let profile = root.join("devnet");
    let crypto = profile.join("crypto");
    let publish = run(&["config", "publish", "--network", "devnet"]);
    assert!(publish.status.success(), "{publish:?}");
    fs::remove_file(profile.join("config.json")).unwrap();
    fs::create_dir_all(&crypto).unwrap();
    for file in CRYPTO_FILES {
        if file != "milestones.json" {
            fs::write(crypto.join(file), "{}").unwrap();
        }
    }
    needs_network();
    let selected = run(&["checkpoint", "show", "--json", "--network", "devnet"]);
    assert!(selected.status.success(), "{selected:?}");
    fs::write(crypto.join("milestones.json"), "{}").unwrap();
    let discovered = run(&show);
    assert!(discovered.status.success(), "{discovered:?}");
    assert_eq!(discovered.stdout, selected.stdout);
    let verify = run(&["checkpoint", "verify"]);
    assert!(String::from_utf8_lossy(&verify.stderr).contains("no checkpoint for this network"));
    let missing = run(&snapshot);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("there is no store in"));

    let second = root.join("other/crypto");
    fs::create_dir_all(&second).unwrap();
    for file in CRYPTO_FILES {
        fs::write(second.join(file), "{}").unwrap();
    }
    needs_network();
    fs::write(root.join("config.json"), r#"{"network":"devnet"}"#).unwrap();
    assert_eq!(run(&show).stdout, selected.stdout);
}

#[test]
fn the_command_line_names_show_and_verify() {
    let line = |text: &str| parse(text.split_whitespace().map(OsString::from).collect());
    assert_eq!(
        line("heartwood checkpoint show --network devnet --json").expect("parsed"),
        Command::Checkpoint(CheckpointCommand::Show(ShowFlags {
            instance: heartwood_cli::instance::InstanceFlags {
                token: None,
                network: Some("devnet".to_owned()),
            },
            json: true,
        }))
    );
    assert!(matches!(
        line("heartwood checkpoint verify --token node1").expect("parsed"),
        Command::Checkpoint(CheckpointCommand::Verify(_))
    ));
    assert!(line("heartwood checkpoint").is_err());
}
