//! `network generate` for the devnet profile: the files, their modes, the pinned hash, the same
//! bytes for the same nonce and epoch, the genesis of the stored vector, and the refusals of its
//! flags. The keys are the public seed fixture's.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use heartwood_cli::network::generate;
use heartwood_cli::{GenerateOptions, NetworkError, Profile};
use heartwood_crypto::{Milestones, Network};
use heartwood_kernel::ManualClock;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use serde_json::Value;

const NONCE: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// The SHA-256 of the default development milestones text of 53 seats.
const DEFAULT_MILESTONES_SHA256: &str =
    "6655c0697a55036700fdffd4d60aac9525f0ab6b47dc79bdac0c6c96a4033ad2";
const VECTOR_HASH: &str = "4d207400b1cf522fcaab1a76275b706839729266d07457e1b69cd7664be1b537";

/// A directory of its own under the system's temporary directory, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path =
            std::env::temp_dir().join(format!("hw-network-generate-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a directory");
        Dir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn options(out: &Path) -> GenerateOptions {
    GenerateOptions {
        network: "iceroot-devnet".into(),
        seed: "unused".into(),
        epoch: Some("2026-01-01T00:00:00.000Z".into()),
        profile: Profile::Devnet,
        hrp: None,
        ceremony_nonce: Some(NONCE.into()),
        token: None,
        symbol: None,
        explorer: None,
        out: out.to_path_buf(),
        chain_only: true,
        force: false,
        donation_validators: None,
        rounds_by_slot: false,
        fields_from: false,
        milestone_entries: Vec::new(),
    }
}

fn text(dir: &Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn mode(dir: &Path, name: &str) -> u32 {
    fs::metadata(dir.join(name))
        .expect("a file")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn the_devnet_chain_is_the_stored_vectors_and_every_file_is_written_as_documented() {
    let dir = Dir::new("vector");
    let clock = ManualClock::new(0);
    let generated = generate(&options(dir.path()), &clock).expect("generates");
    assert_eq!(generated.genesis_id, VECTOR_HASH);
    assert_eq!(generated.epoch, "2026-01-01T00:00:00Z");
    assert_eq!(generated.validators.len(), 53);
    let names: Vec<_> = generated
        .files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "crypto/network.json",
            "crypto/milestones.json",
            "crypto/genesisBlock.json",
            "crypto/exceptions.json",
            "genesis-manifest.json",
            "validators.json",
            "wallets.json"
        ]
    );
    // The configuration files load, and the network pins the genesis hash.
    let network = Network::load(&text(dir.path(), "crypto/network.json")).expect("network.json");
    assert_eq!(network.name, "iceroot-devnet");
    assert_eq!(network.chain_id, 27_668);
    assert_eq!(
        network.genesis_hash.map(|h| h.to_vec()),
        Some(hex_of(VECTOR_HASH))
    );
    let milestones = Milestones::load(&text(dir.path(), "crypto/milestones.json"), network.hrp)
        .expect("milestones.json");
    assert_eq!(milestones.at(1).active_validators, Some(53));
    milestones.require_complete().expect("complete");
    // The genesis file holds the bytes, the id, the ceremony and a decoded view.
    let genesis: Value =
        serde_json::from_str(&text(dir.path(), "crypto/genesisBlock.json")).unwrap();
    assert_eq!(genesis["id"], VECTOR_HASH);
    assert_eq!(genesis["ceremonyNonce"], NONCE);
    assert_eq!(
        genesis["ceremonyId"],
        "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1"
    );
    assert_eq!(genesis["block"].as_str().unwrap().len(), 2 * 842_247);
    let transactions = genesis["view"]["transactions"].as_array().unwrap();
    assert_eq!(transactions.len(), 54);
    assert_eq!(transactions[0]["type"], "GENESIS_ISSUE");
    assert_eq!(transactions[0]["lines"].as_array().unwrap().len(), 3);
    assert_eq!(transactions[1]["type"], "VALIDATOR_REGISTER");
    // The manifest names the files it hashes.
    let manifest: Value = serde_json::from_str(&text(dir.path(), "genesis-manifest.json")).unwrap();
    assert_eq!(manifest["ceremonyNonce"], NONCE);
    let outputs: Vec<&str> = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert!(outputs.contains(&"genesisBlock.json") && outputs.contains(&"genesis-hash"));
    assert!(outputs.contains(&"exceptions.json"), "{outputs:?}");
    // The key files are private; the others are not.
    assert_eq!(mode(dir.path(), "validators.json"), 0o600);
    assert_eq!(mode(dir.path(), "wallets.json"), 0o600);
    assert_eq!(mode(dir.path(), "crypto/genesisBlock.json"), 0o644);
    assert_eq!(mode(dir.path(), "crypto/exceptions.json"), 0o644);
    // One entry per validator, named by its address, with the seed and the id of its key.
    let keys: Value = serde_json::from_str(&text(dir.path(), "validators.json")).unwrap();
    assert_eq!(keys["format"], "heartwood-validator-keys/1");
    let entries = keys["validators"].as_array().unwrap();
    assert_eq!(entries.len(), 53);
    assert!(entries[0]["address"].as_str().unwrap().starts_with("tice1"));
    assert_eq!(entries[0]["consensus"]["seed"].as_str().unwrap().len(), 64);
    assert_eq!(entries[0]["consensus"]["keyId"].as_str().unwrap().len(), 64);
    let seed = generated.validators[0].secret_key.as_str();
    assert_eq!(entries[0]["consensus"]["seed"], seed);
    let wallets: Value = serde_json::from_str(&text(dir.path(), "wallets.json")).unwrap();
    assert_eq!(wallets["accounts"].as_array().unwrap().len(), 3);
    assert_eq!(
        wallets["accounts"][0]["genesisBalance"],
        "34000000000000000000000000"
    );
    assert_eq!(wallets["validators"].as_array().unwrap().len(), 53);
}

fn hex_of(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_chain_only_directory_holds_the_exceptions_file_and_the_node_s_loader_reads_it() {
    let dir = Dir::new("loader");
    let clock = ManualClock::new(0);
    generate(&options(dir.path()), &clock).expect("generates");
    assert_eq!(text(dir.path(), "crypto/exceptions.json"), "{}\n");
    let crypto = heartwood_kernel::config::crypto::load(&dir.path().join("crypto"))
        .expect("the four files load");
    assert_eq!(crypto.network.name, "iceroot-devnet");
    assert_eq!(
        crypto.network.genesis_hash.map(|h| h.to_vec()),
        Some(hex_of(VECTOR_HASH))
    );
}

#[test]
fn the_same_options_give_the_same_files_and_a_full_directory_is_refused_without_force() {
    const FILES: [&str; 7] = [
        "crypto/network.json",
        "crypto/milestones.json",
        "crypto/genesisBlock.json",
        "crypto/exceptions.json",
        "genesis-manifest.json",
        "validators.json",
        "wallets.json",
    ];
    let dir = Dir::new("again");
    let clock = ManualClock::new(0);
    generate(&options(dir.path()), &clock).expect("generates");
    let first: Vec<String> = FILES.iter().map(|name| text(dir.path(), name)).collect();
    // A full directory is refused at once, before anything is built.
    let again = generate(&options(dir.path()), &clock);
    assert!(
        matches!(again, Err(NetworkError::Exists { .. })),
        "{again:?}"
    );
    // With --force the files are written again, to the same bytes.
    let mut forced = options(dir.path());
    forced.force = true;
    generate(&forced, &clock).expect("generates over the files");
    for (name, before) in FILES.iter().zip(&first) {
        assert_eq!(&text(dir.path(), name), before, "{name}");
    }
}

#[test]
fn the_nonce_is_drawn_when_none_is_given_and_the_epoch_is_the_clocks() {
    let dir = Dir::new("drawn");
    let clock = ManualClock::new(1_767_225_600_000);
    let mut drawn = options(dir.path());
    drawn.epoch = None;
    drawn.ceremony_nonce = None;
    let generated = generate(&drawn, &clock).expect("generates");
    assert_eq!(generated.epoch, "2026-01-01T00:00:00Z");
    assert_ne!(
        generated.genesis_id, VECTOR_HASH,
        "another nonce, another genesis"
    );
    let genesis: Value =
        serde_json::from_str(&text(dir.path(), "crypto/genesisBlock.json")).unwrap();
    let nonce = genesis["ceremonyNonce"].as_str().unwrap();
    assert_eq!(nonce.len(), 64);
    assert_ne!(nonce, NONCE);
}

#[test]
fn what_the_devnet_profile_does_not_take_is_refused_before_anything_is_written() {
    let dir = Dir::new("refused");
    let clock = ManualClock::new(0);
    let base = options(dir.path());
    let cases: Vec<(&str, GenerateOptions)> = vec![
        (
            "a token",
            GenerateOptions {
                token: Some("x".into()),
                ..base.clone()
            },
        ),
        (
            "a symbol",
            GenerateOptions {
                symbol: Some("x".into()),
                ..base.clone()
            },
        ),
        (
            "an explorer",
            GenerateOptions {
                explorer: Some("x".into()),
                ..base.clone()
            },
        ),
        (
            "a profile file",
            GenerateOptions {
                profile: Profile::File("p.json".into()),
                ..base.clone()
            },
        ),
        (
            "a prefix",
            GenerateOptions {
                hrp: Some("solar".into()),
                ..base.clone()
            },
        ),
        (
            "a public network's name",
            GenerateOptions {
                network: "iceroot-testnet".into(),
                ..base.clone()
            },
        ),
        (
            "the mainnet's prefix",
            GenerateOptions {
                hrp: Some("ice".into()),
                ..base.clone()
            },
        ),
        (
            "a network name",
            GenerateOptions {
                network: "Not A Name".into(),
                ..base.clone()
            },
        ),
    ];
    for (what, case) in cases {
        let result = generate(&case, &clock);
        assert!(
            matches!(result, Err(NetworkError::Profile { .. })),
            "{what}: {result:?}"
        );
    }
    // A ceremony nonce that is not 64 hexadecimal digits is refused with the word of the genesis
    // commands, `bad_input`, whatever is wrong with it.
    for nonce in ["00", "", &"0".repeat(63), &"0".repeat(65), &"g".repeat(64)] {
        let case = GenerateOptions {
            ceremony_nonce: Some(nonce.to_owned()),
            ..base.clone()
        };
        match generate(&case, &clock) {
            Err(NetworkError::BadInput(reason)) => {
                assert!(!reason.is_empty(), "nonce {nonce:?}");
            }
            other => panic!("nonce {nonce:?}: {other:?}"),
        }
        let text = generate(&case, &clock).unwrap_err().to_string();
        assert!(text.starts_with("bad_input"), "{text}");
        // The refusal names the flag both commands read, not another command's.
        assert!(text.contains("--ceremony-nonce: ceremony nonce"), "{text}");
    }
    let epoch = GenerateOptions {
        epoch: Some("2026-02-30T00:00:00Z".into()),
        ..base.clone()
    };
    assert!(matches!(
        generate(&epoch, &clock),
        Err(NetworkError::Epoch { .. })
    ));
    let instance = GenerateOptions {
        chain_only: false,
        ..base
    };
    let refused = generate(&instance, &clock).unwrap_err();
    assert!(matches!(refused, NetworkError::NotYetBuilt(_)));
    let said = refused.to_string();
    assert!(
        said.contains("--chain-only") && !said.contains("--chainOnly"),
        "{said}"
    );
    assert!(said.contains("config publish"), "{said}");
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing was written"
    );
}

/// The fixture validator `index`'s name: `validator` and two letters in base 26.
fn validator_name(index: usize) -> String {
    let letter = |n: usize| char::from(b'a' + u8::try_from(n).unwrap());
    format!("validator{}{}", letter(index / 26), letter(index % 26))
}

/// The address of the wallet entry `name` in `wallets.json`.
fn wallet_address(wallets: &Value, name: &str) -> String {
    let entry = wallets["validators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not in wallets.json"));
    entry["address"].as_str().unwrap().to_owned()
}

/// The addresses of the donation list of `milestones.json`, sorted as text.
fn donations(dir: &Path) -> Vec<String> {
    let milestones: Value = serde_json::from_str(&text(dir, "crypto/milestones.json")).unwrap();
    let mut listed: Vec<String> = milestones["milestones"][0]["donations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|donation| donation["address"].as_str().unwrap().to_owned())
        .collect();
    listed.sort();
    listed
}

#[test]
fn named_donation_validators_are_the_recipients_and_no_funder_is_one() {
    let named = Dir::new("donations-named");
    let clock = ManualClock::new(0);
    let case = GenerateOptions {
        donation_validators: Some([51, 52]),
        ..options(named.path())
    };
    let generated = generate(&case, &clock).expect("the chain with named recipients");
    // The milestones file differs from the default one, and the genesis manifest names its hash
    // (the genesis block's hash does not depend on the milestones: the manifest is what records
    // them, so the hash of the file is what tells two chains of one epoch and nonce apart).
    let milestones_hash = hex::encode(&sha256(
        text(named.path(), "crypto/milestones.json").as_bytes(),
    ));
    assert_ne!(milestones_hash, DEFAULT_MILESTONES_SHA256);
    let manifest = text(named.path(), "genesis-manifest.json");
    assert!(manifest.contains(&milestones_hash));
    assert!(!manifest.contains(DEFAULT_MILESTONES_SHA256));
    assert_eq!(generated.validators.len(), 53);
    // The recipients are the accounts of the two validators.
    let wallets: Value = serde_json::from_str(&text(named.path(), "wallets.json")).unwrap();
    let mut want = vec![
        wallet_address(&wallets, &validator_name(51)),
        wallet_address(&wallets, &validator_name(52)),
    ];
    want.sort();
    assert_eq!(donations(named.path()), want);
    // None of the three plain accounts, the end-to-end funders, is a recipient (0, 1 and 2).
    let funders: Vec<String> = wallets["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| account["address"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(funders.len(), 3);
    for recipient in donations(named.path()) {
        assert!(!funders.contains(&recipient), "{recipient} is a funder");
    }
    // The validators that declare terms in the end-to-end legs (0 and 1) are not recipients.
    for declaring in [0, 1] {
        let address = wallet_address(&wallets, &validator_name(declaring));
        assert!(!donations(named.path()).contains(&address));
    }
}

#[test]
fn a_repeated_or_missing_donation_validator_is_refused_before_anything_is_written() {
    let dir = Dir::new("donations-refused");
    let clock = ManualClock::new(0);
    for pair in [[7, 7], [0, 53], [53, 0]] {
        let case = GenerateOptions {
            donation_validators: Some(pair),
            ..options(dir.path())
        };
        let result = generate(&case, &clock);
        assert!(
            matches!(&result, Err(NetworkError::Genesis(text)) if text.contains("donation validators")),
            "{pair:?}: {result:?}"
        );
    }
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing was written"
    );
}

/// Every file under `dir` with its bytes, by path from `dir`.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let name = path.strip_prefix(root).expect("below the root");
                out.insert(name.display().to_string(), fs::read(&path).expect("a file"));
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(dir, dir, &mut files);
    files
}

#[test]
fn rounds_by_slot_changes_the_milestones_and_the_manifest_and_nothing_else() {
    let clock = ManualClock::new(0);
    let (one, two, slots) = (Dir::new("slot-1"), Dir::new("slot-2"), Dir::new("slot-3"));
    let default = generate(&options(one.path()), &clock).expect("the default chain");
    generate(&options(two.path()), &clock).expect("the default chain again");
    let case = GenerateOptions {
        rounds_by_slot: true,
        ..options(slots.path())
    };
    let by_slot = generate(&case, &clock).expect("the chain by slot");
    // Without the option a chain is the same chain, file for file.
    let (first, second, third) = (tree(one.path()), tree(two.path()), tree(slots.path()));
    assert_eq!(first, second);
    assert_eq!(
        first.keys().collect::<Vec<_>>(),
        third.keys().collect::<Vec<_>>()
    );
    // With it only the milestones and the manifest that records them differ; the genesis block,
    // and so its hash, does not depend on the milestones.
    let differing: Vec<&String> = first
        .keys()
        .filter(|name| first.get(*name) != third.get(*name))
        .collect();
    assert_eq!(
        differing,
        ["crypto/milestones.json", "genesis-manifest.json"]
    );
    assert_eq!(default.genesis_id, by_slot.genesis_id);
    assert_eq!(by_slot.genesis_id, VECTOR_HASH);
    // The file loads as a milestones file, sets the switch at height 1 and names its hash in the
    // manifest.
    let milestones = text(slots.path(), "crypto/milestones.json");
    let loaded = Milestones::load(&milestones, heartwood_primitives::Hrp::Tice).expect("loads");
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
    assert_eq!(loaded.at(1).active_validators, Some(53));
    let manifest = text(slots.path(), "genesis-manifest.json");
    assert!(manifest.contains(&hex::encode(&sha256(milestones.as_bytes()))));
    assert!(!manifest.contains(DEFAULT_MILESTONES_SHA256));
}

#[test]
fn rounds_by_slot_is_refused_on_every_non_development_network_with_nothing_written() {
    let dir = Dir::new("slot-refused");
    let clock = ManualClock::new(0);
    let base = GenerateOptions {
        rounds_by_slot: true,
        ..options(dir.path())
    };
    let mut cases: Vec<(String, GenerateOptions)> = Vec::new();
    for network in ["iceroot-mainnet", "iceroot-testnet", "mainnet", "testnet"] {
        cases.push((
            format!("the network {network}"),
            GenerateOptions {
                network: network.into(),
                ..base.clone()
            },
        ));
        cases.push((
            format!("the network {network} with the prefix ice"),
            GenerateOptions {
                network: network.into(),
                hrp: Some("ice".into()),
                ..base.clone()
            },
        ));
    }
    cases.push((
        "the prefix ice".into(),
        GenerateOptions {
            hrp: Some("ice".into()),
            ..base.clone()
        },
    ));
    for (what, case) in cases {
        // The refusal is the network guard's, whatever the option says: the keys are public.
        let result = generate(&case, &clock);
        assert!(
            matches!(&result, Err(NetworkError::Profile { reason, .. })
                if reason.contains("not a development network") || reason.contains("prefix ice")),
            "{what}: {result:?}"
        );
    }
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing was written"
    );
    // The same options on a development network are accepted.
    assert!(generate(&base, &clock).is_ok());
}

#[test]
fn fields_from_changes_the_milestones_and_the_manifest_and_nothing_else() {
    let clock = ManualClock::new(0);
    let (slots, lifted) = (Dir::new("fields-1"), Dir::new("fields-2"));
    let by_slot = GenerateOptions {
        rounds_by_slot: true,
        ..options(slots.path())
    };
    let case = GenerateOptions {
        rounds_by_slot: true,
        fields_from: true,
        ..options(lifted.path())
    };
    let before = generate(&by_slot, &clock).expect("the chain by slot");
    let after = generate(&case, &clock).expect("the chain with the fields lifted");
    assert_eq!(before.genesis_id, after.genesis_id);
    assert_eq!(after.genesis_id, VECTOR_HASH);
    let (first, second) = (tree(slots.path()), tree(lifted.path()));
    let differing: Vec<&String> = first
        .keys()
        .filter(|name| first.get(*name) != second.get(*name))
        .collect();
    assert_eq!(
        differing,
        ["crypto/milestones.json", "genesis-manifest.json"]
    );
    // The production loader takes the file; the fields are lifted from the genesis block on.
    let milestones = text(lifted.path(), "crypto/milestones.json");
    let loaded = Milestones::load(&milestones, heartwood_primitives::Hrp::Tice).expect("loads");
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
    assert!(loaded.at(1).lifts_finality_fields());
    assert!(loaded.at(2).lifts_finality_fields());
    let manifest = text(lifted.path(), "genesis-manifest.json");
    assert!(manifest.contains(&hex::encode(&sha256(milestones.as_bytes()))));
}

#[test]
fn fields_from_is_refused_on_every_non_development_network_with_nothing_written() {
    let dir = Dir::new("fields-refused");
    let clock = ManualClock::new(0);
    let base = GenerateOptions {
        rounds_by_slot: true,
        fields_from: true,
        ..options(dir.path())
    };
    for network in ["iceroot-mainnet", "iceroot-testnet", "mainnet", "testnet"] {
        for hrp in [None, Some("ice".to_owned())] {
            let case = GenerateOptions {
                network: network.into(),
                hrp,
                ..base.clone()
            };
            let result = generate(&case, &clock);
            assert!(
                matches!(&result, Err(NetworkError::Profile { reason, .. })
                    if reason.contains("not a development network")),
                "{network}: {result:?}"
            );
        }
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(generate(&base, &clock).is_ok());
}

#[test]
fn fields_from_without_rounds_by_slot_is_refused_with_nothing_written() {
    let dir = Dir::new("fields-no-slot");
    let case = GenerateOptions {
        fields_from: true,
        ..options(dir.path())
    };
    let result = generate(&case, &ManualClock::new(0));
    assert!(
        matches!(&result, Err(NetworkError::Genesis(text)) if text.contains("chain by slot")),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

fn entry(text: &str) -> heartwood_crypto::genesis::devnet::EntrySetting {
    text.parse().expect("a milestone entry setting")
}

#[test]
fn a_milestone_entry_adds_one_entry_and_the_manifest_names_the_file_with_it() {
    let clock = ManualClock::new(0);
    let (one, two) = (Dir::new("entry-1"), Dir::new("entry-2"));
    let default = generate(&options(one.path()), &clock).expect("the default chain");
    let case = GenerateOptions {
        milestone_entries: vec![entry("54:protocolVersion=2")],
        ..options(two.path())
    };
    let with = generate(&case, &clock).expect("the chain with an entry");
    assert_eq!(default.genesis_id, with.genesis_id);
    let differing: Vec<String> = default
        .files
        .iter()
        .map(|file| file.to_string_lossy().into_owned())
        .filter(|name| text(one.path(), name) != text(two.path(), name))
        .collect();
    assert_eq!(
        differing,
        ["crypto/milestones.json", "genesis-manifest.json"]
    );
    let milestones = text(two.path(), "crypto/milestones.json");
    let loaded = Milestones::load(&milestones, heartwood_primitives::Hrp::Tice).expect("loads");
    assert_eq!(loaded.entries().len(), 2);
    assert_eq!(loaded.at(53).protocol_version, Some(1));
    assert_eq!(loaded.at(54).protocol_version, Some(2));
    // Without entries the file is the default one, byte for byte.
    assert_eq!(
        hex::encode(&sha256(
            text(one.path(), "crypto/milestones.json").as_bytes()
        )),
        DEFAULT_MILESTONES_SHA256
    );
}

#[test]
fn a_milestone_entry_is_refused_on_every_non_development_network_with_nothing_written() {
    let dir = Dir::new("entry-refused");
    let clock = ManualClock::new(0);
    let base = GenerateOptions {
        milestone_entries: vec![entry("54:protocolVersion=2")],
        ..options(dir.path())
    };
    for network in ["iceroot-mainnet", "iceroot-testnet", "mainnet", "testnet"] {
        let case = GenerateOptions {
            network: network.into(),
            ..base.clone()
        };
        let result = generate(&case, &clock);
        assert!(
            matches!(&result, Err(NetworkError::Profile { reason, .. })
                if reason.contains("not a development network")),
            "{network}: {result:?}"
        );
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(generate(&base, &clock).is_ok());
}

#[test]
fn a_milestone_entry_on_a_chain_by_slot_is_written_after_the_first_entry_and_the_loader_judges_it()
{
    let dir = Dir::new("entry-by-slot");
    let case = GenerateOptions {
        milestone_entries: vec![entry("54:protocolVersion=2")],
        rounds_by_slot: true,
        ..options(dir.path())
    };
    generate(&case, &ManualClock::new(0)).expect("the chain by slot with an entry above height 1");
    let milestones = text(dir.path(), "crypto/milestones.json");
    let loaded = Milestones::load(&milestones, heartwood_primitives::Hrp::Tice).expect("loads");
    assert_eq!(loaded.entries().len(), 2);
    assert_eq!(loaded.at(53).protocol_version, Some(1));
    assert_eq!(loaded.at(54).protocol_version, Some(2));
    // A key the loader refuses at that height is refused, with nothing written.
    let refused = Dir::new("entry-by-slot-refused");
    let bad = GenerateOptions {
        milestone_entries: vec![entry("54:finality.fieldsFrom=true")],
        rounds_by_slot: true,
        ..options(refused.path())
    };
    assert!(generate(&bad, &ManualClock::new(0)).is_err());
    assert_eq!(fs::read_dir(refused.path()).unwrap().count(), 0);
}

#[test]
fn a_setting_of_the_first_entry_adds_a_key_to_it_and_changes_two_files_not_the_chain() {
    let clock = ManualClock::new(0);
    let (one, two) = (Dir::new("first-1"), Dir::new("first-2"));
    let by_slot = GenerateOptions {
        rounds_by_slot: true,
        ..options(one.path())
    };
    let plain = generate(&by_slot, &clock).expect("the chain by slot");
    let case = GenerateOptions {
        milestone_entries: vec![entry("1:finality.fieldsFrom=true")],
        ..GenerateOptions {
            out: two.path().to_path_buf(),
            ..by_slot.clone()
        }
    };
    let with = generate(&case, &clock).expect("the chain with a setting of its first entry");
    assert_eq!(plain.genesis_id, with.genesis_id);
    let differing: Vec<String> = plain
        .files
        .iter()
        .map(|file| file.to_string_lossy().into_owned())
        .filter(|name| text(one.path(), name) != text(two.path(), name))
        .collect();
    assert_eq!(
        differing,
        ["crypto/milestones.json", "genesis-manifest.json"]
    );
    let milestones = text(two.path(), "crypto/milestones.json");
    let loaded = Milestones::load(&milestones, heartwood_primitives::Hrp::Tice).expect("loads");
    assert_eq!(loaded.entries().len(), 1);
    assert_eq!(loaded.at(1).rounds_by_slot, Some(true));
    assert!(milestones.contains("\"finality.fieldsFrom\": true"));
}

#[test]
fn a_setting_of_the_first_entry_is_refused_on_every_non_development_network_with_nothing_written() {
    let dir = Dir::new("first-refused");
    let clock = ManualClock::new(0);
    let base = GenerateOptions {
        rounds_by_slot: true,
        milestone_entries: vec![entry("1:finality.fieldsFrom=true")],
        ..options(dir.path())
    };
    for network in ["iceroot-mainnet", "iceroot-testnet", "mainnet", "testnet"] {
        let case = GenerateOptions {
            network: network.into(),
            ..base.clone()
        };
        let result = generate(&case, &clock);
        assert!(
            matches!(&result, Err(NetworkError::Profile { reason, .. })
                if reason.contains("not a development network")),
            "{network}: {result:?}"
        );
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(generate(&base, &clock).is_ok());
}

#[test]
fn a_setting_of_the_first_entry_without_rounds_by_slot_is_refused_with_nothing_written() {
    let dir = Dir::new("first-no-slot");
    let case = GenerateOptions {
        milestone_entries: vec![entry("1:finality.fieldsFrom=true")],
        ..options(dir.path())
    };
    let result = generate(&case, &ManualClock::new(0));
    assert!(matches!(&result, Err(NetworkError::Genesis(text)) if text.contains("chain by slot")));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_key_or_value_of_the_first_entry_the_loader_refuses_is_refused_with_nothing_written() {
    let dir = Dir::new("first-loader");
    let clock = ManualClock::new(0);
    for setting in [
        "1:noSuchKey=1",
        "1:seedbed.htlc=7",
        "1:finality.fieldsFrom=\"yes\"",
    ] {
        let case = GenerateOptions {
            rounds_by_slot: true,
            milestone_entries: vec![entry(setting)],
            ..options(dir.path())
        };
        let result = generate(&case, &clock);
        assert!(
            matches!(&result, Err(NetworkError::Profile { reason, .. })
                if reason.starts_with("milestones.json:")),
            "{setting}: {result:?}"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "{setting}");
    }
    // A key the first entry sets already is not written twice.
    let case = GenerateOptions {
        rounds_by_slot: true,
        milestone_entries: vec![entry("1:protocolVersion=2")],
        ..options(dir.path())
    };
    assert!(matches!(
        generate(&case, &clock),
        Err(NetworkError::Genesis(_))
    ));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn the_generator_reads_the_milestones_with_the_asset_release_s_rules_for_the_network_s_chain_id() {
    // A first entry that turns time locks on without `seedbed.assets`: the identity release's
    // loader takes such a file, the asset release refuses it (`feature_dependency`), and so does
    // the generator, before anything is written.
    let (refused, plain) = (Dir::new("release-refused"), Dir::new("release-plain"));
    let clock = ManualClock::new(0);
    let case = GenerateOptions {
        rounds_by_slot: true,
        milestone_entries: vec![entry("1:seedbed.timeLocks=true")],
        ..options(refused.path())
    };
    let result = generate(&case, &clock);
    assert!(
        matches!(&result, Err(NetworkError::Profile { reason, .. })
            if reason.starts_with("milestones.json:")
                && reason.contains("seedbed.timeLocks needs seedbed.assets")),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(refused.path()).unwrap().count(), 0);
    // The same chain without the key is generated as before, and its file loads alike through
    // both loaders.
    let by_slot = GenerateOptions {
        rounds_by_slot: true,
        ..options(plain.path())
    };
    generate(&by_slot, &clock).expect("the chain by slot");
    let milestones = text(plain.path(), "crypto/milestones.json");
    let network = Network::load(&text(plain.path(), "crypto/network.json")).expect("a network");
    let identity = Milestones::load(&milestones, network.hrp).expect("loads");
    let release =
        Milestones::load_seedbed(&milestones, network.hrp, network.chain_id).expect("loads");
    assert_eq!(identity, release);
}
