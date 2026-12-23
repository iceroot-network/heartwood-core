//! The crypto files: the all-four rule, the strict schema of the milestone, network and
//! exceptions files (unknown keys, old names with their hints, nulls, shapes, a height twice), and
//! the loaders that run after it.

use std::fs;

use heartwood_kernel::config::crypto::{self, CryptoTexts, FILES};
use heartwood_kernel::config::{CryptoFilesError, KeyProblem, SchemaError};
use serde_json::{Value, json};

const NETWORK: &str = r#"{
    "name": "iceroot-devnet",
    "chainId": 27668,
    "hrp": "tice",
    "epoch": "2026-01-01T00:00:00Z",
    "token": { "symbol": "ROOT", "decimals": 18 },
    "slip44": 1,
    "ports": { "p2p": 27668, "api": 27669, "indexer": 27670 }
}"#;

/// The first entry of a devnet's milestone file: every consensus value a node reads.
fn entry() -> Value {
    json!({
        "height": 1, "block.headerVersions": [1], "transaction.formats": [1], "activeValidators": 53,
        "blockTime": 8,
        "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000",
                         "2100000000000000000", "2200000000000000000"],
        "reward.secondary": "1800000000000000000",
        "donations": [
            {"address": "tice1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs9gzz6f", "basisPoints": 500},
            {"address": "tice1qgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqg7990p", "basisPoints": 500},
        ],
        "feeBasisPoints": 9000, "dynamicFees.minFee": "31250000000000",
        "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": {"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
            "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
            "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000},
        "burn.minimumAmount": "20000000000000000", "validator.revokeDelay": 106,
        "vote": {"minEntries": 20, "maxEntries": 53, "maxBasisPointsPerValidator": 500, "maxContentBytes": 1280},
        "voteWeight.supplyThresholdBasisPoints": 500, "names.listVersion": 1,
        "block.maxTransactions": 150, "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
        "multisig.maxKeys": 5, "p2p.minimumVersions": [">=0.1.0"], "protocolVersion": 1,
    })
}

/// The four texts of a devnet: two entries, the second raising the block time.
fn devnet() -> CryptoTexts {
    let milestones = json!({"milestones": [entry(), {"height": 2, "blockTime": 9}]});
    CryptoTexts {
        network: Some(NETWORK.to_owned()),
        milestones: Some(milestones.to_string()),
        genesis: Some(json!({"height": 1}).to_string()),
        exceptions: Some("{}".to_owned()),
    }
}

fn parsed(text: &Option<String>) -> Value {
    serde_json::from_str(text.as_deref().expect("a text")).expect("JSON")
}

/// The devnet with its milestone entries changed by `change`.
fn with_entries(change: impl FnOnce(&mut Vec<Value>)) -> CryptoTexts {
    let mut texts = devnet();
    let mut file = parsed(&texts.milestones);
    change(file["milestones"].as_array_mut().expect("a list"));
    texts.milestones = Some(file.to_string());
    texts
}

/// The devnet with `key` of the entry at `index` set to `value`.
fn entry_key(index: usize, key: &str, value: Value) -> CryptoTexts {
    with_entries(|entries| {
        entries[index][key] = value;
    })
}

/// The devnet with `key` of its network file set to `value`.
fn network_key(key: &str, value: Value) -> CryptoTexts {
    let mut texts = devnet();
    let mut file = parsed(&texts.network);
    file[key] = value;
    texts.network = Some(file.to_string());
    texts
}

fn refusal(texts: &CryptoTexts) -> CryptoFilesError {
    crypto::parse(texts).expect_err("the files are refused")
}

fn key_problem(texts: &CryptoTexts) -> (&'static str, Option<u64>, String, KeyProblem) {
    match refusal(texts) {
        CryptoFilesError::Schema(SchemaError::Key {
            file,
            height,
            path,
            problem,
        }) => (file, height, path, problem),
        other => panic!("not a key refusal: {other:?}"),
    }
}

#[test]
fn the_devnet_files_load_and_are_complete() {
    let files = crypto::parse(&devnet()).expect("the texts load");
    assert_eq!(files.network.chain_id, 27668);
    assert_eq!(files.milestones.all().len(), 2);
    assert_eq!(files.milestones.at(1).block_time, Some(8));
    assert_eq!(files.milestones.at(54).block_time, Some(9));
    files
        .milestones
        .require_complete()
        .expect("every consensus key is set");
    assert_eq!(files.genesis["height"], 1);
    // The same files from a directory.
    let dir = std::env::temp_dir().join(format!("heartwood-kernel-ids-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("a directory");
    let texts = devnet();
    let all = [
        &texts.network,
        &texts.milestones,
        &texts.genesis,
        &texts.exceptions,
    ];
    for (file, text) in FILES.into_iter().zip(all) {
        fs::write(dir.join(file), text.as_deref().expect("a text")).expect("written");
    }
    assert_eq!(crypto::load(&dir).expect("the directory loads"), files);
    fs::remove_dir_all(&dir).expect("removed");
}

#[test]
fn all_four_files_are_required() {
    let mut texts = devnet();
    texts.genesis = None;
    let error = refusal(&texts);
    assert_eq!(
        error,
        CryptoFilesError::Missing {
            files: vec!["genesisBlock.json"]
        }
    );
    assert!(error.to_string().contains("genesisBlock.json"), "{error}");
    texts.network = None;
    texts.exceptions = None;
    assert_eq!(
        refusal(&texts),
        CryptoFilesError::Missing {
            files: vec!["network.json", "genesisBlock.json", "exceptions.json"]
        }
    );
    let empty =
        std::env::temp_dir().join(format!("heartwood-kernel-config-{}", std::process::id()));
    fs::create_dir_all(&empty).expect("a directory");
    assert_eq!(
        crypto::load(&empty),
        Err(CryptoFilesError::Missing {
            files: FILES.to_vec()
        })
    );
    fs::remove_dir_all(&empty).expect("removed");
}

#[test]
fn each_file_must_be_json() {
    for (index, file) in FILES.into_iter().enumerate() {
        let mut texts = devnet();
        let slot = [
            &mut texts.network,
            &mut texts.milestones,
            &mut texts.genesis,
            &mut texts.exceptions,
        ]
        .into_iter()
        .nth(index)
        .expect("four files");
        *slot = Some("{".into());
        match refusal(&texts) {
            CryptoFilesError::Json { file: named, .. } => assert_eq!(named, file),
            other => panic!("{file}: {other:?}"),
        }
    }
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    let cases = [
        (0, "aip11", json!(true), "aip11"),
        (0, "vendorFieldLength", json!(255), "vendorFieldLength"),
        (
            0,
            "dynamicFees.addonBytes",
            json!({"payment": 1}),
            "dynamicFees.addonBytes.payment",
        ),
        (
            0,
            "dynamicFees.addonBytes",
            json!({"burn": 1}),
            "dynamicFees.addonBytes.burn",
        ),
        (
            0,
            "dynamicFees.witnessAllowance",
            json!({"secp256k1-bip340": 1}),
            "dynamicFees.witnessAllowance.secp256k1-bip340",
        ),
        (
            0,
            "vote",
            json!({"minEntries": 1, "maxEntries": 2, "extra": 3}),
            "vote.extra",
        ),
        (
            0,
            "donations",
            json!([{"address": "x", "basisPoints": 1, "purpose": "x"}]),
            "donations.0.purpose",
        ),
        (1, "multiPaymentLimit", json!(64), "multiPaymentLimit"),
    ];
    for (index, key, value, path) in cases {
        let (file, height, named, problem) = key_problem(&entry_key(index, key, value));
        let want = Some(u64::try_from(index).expect("small") + 1);
        assert_eq!(
            (file, height, named.as_str()),
            ("milestones.json", want, path)
        );
        assert_eq!(problem, KeyProblem::Unknown, "{path}");
    }
    let error = refusal(&entry_key(0, "aip11", json!(true)));
    assert_eq!(
        error.to_string(),
        "milestones.json at height 1: aip11 is not a known key"
    );
    for (key, path) in [("wallet", "wallet"), ("headerSetHash", "headerSetHash")] {
        let (file, height, named, problem) = key_problem(&network_key(key, json!("x")));
        assert_eq!(
            (file, height, named.as_str(), problem),
            ("network.json", None, path, KeyProblem::Unknown)
        );
    }
    let (_, _, named, _) = key_problem(&network_key(
        "ports",
        json!({"p2p": 1, "api": 2, "indexer": 3, "x": 4}),
    ));
    assert_eq!(named, "ports.x");
}

#[test]
fn every_old_name_is_refused_with_its_hint() {
    let milestone_keys = [
        ("activeDelegates", "activeValidators"),
        ("delegates", "validators"),
        ("username", "name"),
        ("vendorField", "memo"),
        ("nethash", "chainId"),
        ("delegateRegistration", "validatorRegistration"),
        ("delegateResignation", "no surcharge key"),
        ("delegateUpdate", "validatorUpdate"),
        ("secondSignature", "secondKeyRegister"),
        ("totalAmount", "computed by the API"),
        ("epoch", "network.json"),
        ("reward", "reward.tiers"),
        ("dynamicReward", "reward.secondary"),
        ("block", "block.headerVersions"),
        ("transaction", "transaction.formats"),
        ("schemes", "ML-DSA-65"),
        ("ranking", "address"),
        ("multisig", "multisig.maxKeys"),
        ("blocksToRevokeDelegateResignation", "validator.revokeDelay"),
        ("burn", "burn.minimumAmount"),
        ("fees", "dynamicFees.minFee"),
        ("dynamicFees", "dynamicFees.addonBytes"),
        ("transfer", "one recipient"),
        ("p2p", "p2p.minimumVersions"),
        ("legacyTransfer", "removed"),
        ("legacyVote", "removed"),
        ("bip340", "ML-DSA-65"),
        ("acceptLegacySchnorrTransactions", "ML-DSA-65"),
        ("htlcEnabled", "seedbed.htlc"),
    ];
    for (key, hint) in milestone_keys {
        let (file, height, path, problem) = key_problem(&entry_key(0, key, json!(1)));
        assert_eq!(
            (file, height, path.as_str()),
            ("milestones.json", Some(1), key)
        );
        let KeyProblem::Renamed(text) = problem else {
            panic!("{key}: {problem:?}")
        };
        assert!(text.contains(hint), "{key}: {text}");
        assert!(
            refusal(&entry_key(0, key, json!(1)))
                .to_string()
                .contains(hint),
            "{key}"
        );
    }
    // The old names inside the fee table carry their replacement too.
    let (_, _, path, problem) = key_problem(&entry_key(
        0,
        "dynamicFees.addonBytes",
        json!({"secondSignature": 1}),
    ));
    assert_eq!(path, "dynamicFees.addonBytes.secondSignature");
    assert_eq!(problem, KeyProblem::Renamed("use secondKeyRegister"));
    let network_keys = [
        ("networkByte", "no network byte"),
        ("wif", "no network byte"),
        ("pubKeyHash", "no network byte"),
        ("nethash", "chainId"),
        ("messagePrefix", "message prefix"),
        ("addressCharacter", "hrp"),
        ("bip32", "derivation"),
        ("client", "token"),
    ];
    for (key, hint) in network_keys {
        let (file, height, path, problem) = key_problem(&network_key(key, json!(1)));
        assert_eq!((file, height, path.as_str()), ("network.json", None, key));
        let KeyProblem::Renamed(text) = problem else {
            panic!("{key}: {problem:?}")
        };
        assert!(text.contains(hint), "{key}: {text}");
    }
}

#[test]
fn nulls_are_refused_at_any_depth_except_the_genesis_hash() {
    let cases = [
        ("reward.secondary", json!(null), "reward.secondary"),
        ("dynamicFees.minFee", json!(null), "dynamicFees.minFee"),
        (
            "dynamicFees.addonBytes",
            json!({"transfer": null}),
            "dynamicFees.addonBytes.transfer",
        ),
        ("vote", json!({"minEntries": null}), "vote.minEntries"),
        (
            "donations",
            json!([{"address": null}]),
            "donations.0.address",
        ),
        (
            "p2p.minimumVersions",
            json!([">=0.1.0", null]),
            "p2p.minimumVersions.1",
        ),
        ("donations", json!(null), "donations"),
    ];
    for (key, value, path) in cases {
        let (_, _, named, problem) = key_problem(&entry_key(0, key, value));
        assert_eq!((named.as_str(), problem), (path, KeyProblem::Null));
    }
    let (file, _, path, problem) = key_problem(&network_key("ports", json!({"p2p": null})));
    assert_eq!(
        (file, path.as_str(), problem),
        ("network.json", "ports.p2p", KeyProblem::Null)
    );
    assert_eq!(
        refusal(&network_key("slip44", json!(null))).to_string(),
        "network.json: slip44 is null"
    );
    // A network with no genesis yet says `null`.
    crypto::parse(&network_key("genesisHash", json!(null))).expect("no genesis yet");
}

#[test]
fn the_file_and_its_nested_objects_have_their_shapes() {
    for (key, value, path, shape) in [
        ("vote", json!(5), "vote", "an object"),
        (
            "dynamicFees.witnessAllowance",
            json!([]),
            "dynamicFees.witnessAllowance",
            "an object",
        ),
        ("donations", json!({}), "donations", "a list"),
        (
            "p2p.minimumVersions",
            json!(">=0.1.0"),
            "p2p.minimumVersions",
            "a list",
        ),
    ] {
        let (_, _, named, problem) = key_problem(&entry_key(0, key, value));
        assert_eq!((named.as_str(), problem), (path, KeyProblem::Type(shape)));
    }
    for text in [
        "[]",
        "{}",
        r#"{"milestones": 5}"#,
        r#"{"milestones": [], "extra": 1}"#,
        r#"{"other": []}"#,
    ] {
        let mut texts = devnet();
        texts.milestones = Some(text.to_owned());
        let error = refusal(&texts);
        let ok = matches!(error, CryptoFilesError::Schema(SchemaError::Shape))
            || matches!(
                &error,
                CryptoFilesError::Config {
                    file: "milestones.json",
                    ..
                }
            );
        assert!(ok, "{text}: {error:?}");
    }
    let mut texts = devnet();
    texts.milestones = Some("[]".to_owned());
    assert_eq!(
        refusal(&texts),
        CryptoFilesError::Schema(SchemaError::Shape)
    );
}

#[test]
fn a_height_may_appear_once() {
    let twice = with_entries(|entries| {
        let copy = entries[1].clone();
        entries.push(copy);
    });
    assert_eq!(
        refusal(&twice),
        CryptoFilesError::Schema(SchemaError::DuplicateHeight { height: 2 })
    );
    assert_eq!(
        refusal(&twice).to_string(),
        "milestones.json: two milestones at height 2"
    );
    let first = with_entries(|entries| entries.push(json!({"height": 1})));
    assert_eq!(
        refusal(&first),
        CryptoFilesError::Schema(SchemaError::DuplicateHeight { height: 1 })
    );
}

#[test]
fn exceptions_must_be_an_empty_object() {
    for text in [
        "{\"transactions\": []}",
        "[]",
        "null",
        "0",
        "{\"blocks\": null}",
    ] {
        let mut texts = devnet();
        texts.exceptions = Some(text.to_owned());
        let error = refusal(&texts);
        assert_eq!(
            error,
            CryptoFilesError::Schema(SchemaError::Exceptions),
            "{text}"
        );
        assert!(error.to_string().contains("exceptions.json"));
    }
    let mut texts = devnet();
    texts.exceptions = Some(" { } \n".into());
    crypto::parse(&texts).expect("an empty object");
}

#[test]
fn the_crypto_crate_loaders_run_after_the_schema() {
    // A value the strict schema leaves to the milestone loader.
    match refusal(&entry_key(0, "blockTime", json!("8"))) {
        CryptoFilesError::Config { file, source } => {
            assert_eq!(file, "milestones.json");
            assert_eq!(source.code(), "bad_value");
            assert!(source.to_string().contains("blockTime"), "{source}");
        }
        other => panic!("{other:?}"),
    }
    // Donations out of order are the loader's refusal, with the loader's code.
    let swapped = with_entries(|entries| {
        let list = entries[0]["donations"].as_array_mut().expect("a list");
        list.reverse();
    });
    match refusal(&swapped) {
        CryptoFilesError::Config { source, .. } => assert_eq!(source.code(), "donations_unsorted"),
        other => panic!("{other:?}"),
    }
    // A network file of another shape is the network loader's to refuse.
    let mut texts = devnet();
    texts.network = Some("[]".into());
    assert!(matches!(
        refusal(&texts),
        CryptoFilesError::Config {
            file: "network.json",
            ..
        }
    ));
    match refusal(&network_key("chainId", json!(0))) {
        CryptoFilesError::Config { file, source } => {
            assert_eq!((file, source.code()), ("network.json", "bad_value"));
        }
        other => panic!("{other:?}"),
    }
    // The schema runs first: a file with an unknown key and a bad value names the key.
    let both = with_entries(|entries| {
        entries[0]["blockTime"] = json!("8");
        entries[0]["aip11"] = json!(true);
    });
    assert_eq!(key_problem(&both).3, KeyProblem::Unknown);
    // The donation addresses are read with the network's prefix.
    let main = network_key("hrp", json!("ice"));
    match refusal(&main) {
        CryptoFilesError::Config { file, source } => {
            assert_eq!((file, source.code()), ("milestones.json", "wrong_network"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_node_reads_the_milestones_with_the_asset_release_s_rules_for_its_own_chain_id() {
    // A first entry that turns time locks on without `seedbed.assets`: the identity release's
    // loader takes the file, the asset release refuses it (`feature_dependency`).
    let texts = entry_key(0, "seedbed.timeLocks", json!(true));
    let text = texts.milestones.as_deref().expect("a text");
    heartwood_crypto::Milestones::load(text, heartwood_primitives::Hrp::Tice)
        .expect("the identity release's loader takes the file");
    match refusal(&texts) {
        CryptoFilesError::Config { file, source } => {
            assert_eq!(
                (file, source.code()),
                ("milestones.json", "feature_dependency")
            );
            assert!(
                source
                    .to_string()
                    .contains("seedbed.timeLocks needs seedbed.assets"),
                "{source}"
            );
        }
        other => panic!("{other:?}"),
    }
    // The same file without the key loads as before, through both loaders alike.
    let plain = devnet();
    let files = crypto::parse(&plain).expect("the texts load");
    let text = plain.milestones.as_deref().expect("a text");
    let identity = heartwood_crypto::Milestones::load(text, heartwood_primitives::Hrp::Tice)
        .expect("the identity release's loader takes the file");
    assert_eq!(files.milestones, identity);
}

/// A scratch configuration directory holding `manifest`, when given, as its genesis manifest.
fn config_dir(name: &str, manifest: Option<&str>) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("heartwood-kernel-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a directory");
    if let Some(text) = manifest {
        fs::write(dir.join(crypto::MANIFEST_FILE), text).expect("written");
    }
    dir
}

/// The genesis manifest that records the milestones of `texts`, as the builder writes the member.
fn manifest_of(texts: &CryptoTexts) -> String {
    let files = crypto::parse(texts).expect("the texts load");
    let digest = heartwood_crypto::genesis::manifest::milestones_digest(&files.milestones);
    json!({
        "format": heartwood_crypto::genesis::manifest::FORMAT,
        "inputs": [
            {"name": "network", "sha256": "00".repeat(32)},
            {"name": "milestones", "sha256": heartwood_primitives::hex::encode(&digest)},
        ],
    })
    .to_string()
}

#[test]
fn a_manifest_that_records_the_loaded_milestones_passes_and_none_passes() {
    let files = crypto::parse(&devnet()).expect("the texts load");
    let dir = config_dir("seal-agrees", Some(&manifest_of(&devnet())));
    crypto::check_manifest(&dir, &files).expect("the manifest records these milestones");
    // A network-scope key is not covered by the digest.
    let floor = with_entries(|entries| entries[0]["p2p.minimumVersions"] = json!([">=0.2.0"]));
    let raised = crypto::parse(&floor).expect("the texts load");
    crypto::check_manifest(&dir, &raised).expect("a version floor is not a consensus key");
    // No manifest: the node was given the four files only.
    let bare = config_dir("seal-bare", None);
    crypto::check_manifest(&bare, &files).expect("no manifest, no check");
    for dir in [dir, bare] {
        fs::remove_dir_all(&dir).expect("removed");
    }
}

#[test]
fn a_manifest_of_other_milestones_is_refused_with_both_digests() {
    let other = entry_key(0, "blockTime", json!(10));
    let dir = config_dir("seal-differs", Some(&manifest_of(&other)));
    let files = crypto::parse(&devnet()).expect("the texts load");
    let refused = crypto::check_manifest(&dir, &files).expect_err("another chain's milestones");
    let CryptoFilesError::MilestonesDiffer { recorded, found } = &refused else {
        panic!("not the milestones refusal: {refused:?}");
    };
    assert_ne!(recorded, found);
    let text = refused.to_string();
    assert!(
        text.contains("milestones.json does not match genesis-manifest.json")
            && text.contains(recorded.as_str())
            && text.contains(found.as_str()),
        "{text}"
    );
    fs::remove_dir_all(&dir).expect("removed");
}

#[test]
fn a_file_with_entries_appended_after_the_recorded_ones_passes_and_a_changed_recorded_entry_does_not()
 {
    let recorded = manifest_of(&devnet());
    let dir = config_dir("seal-grown", Some(&recorded));
    // A release appended an entry: the manifest records the first two.
    let longer = with_entries(|entries| entries.push(json!({"height": 3, "blockTime": 8})));
    let grown = crypto::parse(&longer).expect("the texts load");
    crypto::check_manifest(&dir, &grown).expect("the recorded entries are the first of the file");
    // Several appended entries, one release after another.
    let longest = with_entries(|entries| {
        entries.push(json!({"height": 3, "blockTime": 8}));
        entries.push(json!({"height": 5, "protocolVersion": 2}));
    });
    let files = crypto::parse(&longest).expect("the texts load");
    crypto::check_manifest(&dir, &files).expect("every appended entry follows the recorded ones");
    // A recorded entry that changed: refused as before, whatever follows it.
    let changed = with_entries(|entries| {
        entries[1]["blockTime"] = json!(10);
        entries.push(json!({"height": 3, "blockTime": 8}));
    });
    let files = crypto::parse(&changed).expect("the texts load");
    assert!(matches!(
        crypto::check_manifest(&dir, &files),
        Err(CryptoFilesError::MilestonesDiffer { .. })
    ));
    // A file shorter than the record (an entry taken away) is refused.
    let manifest = manifest_of(&longer);
    let shorter = config_dir("seal-shorter", Some(&manifest));
    let files = crypto::parse(&devnet()).expect("the texts load");
    assert!(matches!(
        crypto::check_manifest(&shorter, &files),
        Err(CryptoFilesError::MilestonesDiffer { .. })
    ));
    for dir in [dir, shorter] {
        fs::remove_dir_all(&dir).expect("removed");
    }
}

#[test]
fn a_manifest_that_cannot_be_read_is_refused() {
    let files = crypto::parse(&devnet()).expect("the texts load");
    // A directory where the file should be cannot be read.
    let dir = config_dir("seal-unreadable", None);
    fs::create_dir(dir.join(crypto::MANIFEST_FILE)).expect("a directory");
    let refused = crypto::check_manifest(&dir, &files).expect_err("unreadable");
    assert!(matches!(
        refused,
        CryptoFilesError::Read {
            file: "genesis-manifest.json",
            ..
        }
    ));
    fs::remove_dir_all(&dir).expect("removed");
}

/// The devnet on a chain that enforces finality, with a recovery record of 53 validators carried
/// by a second entry beside a protocol version (`docs/finality.md` section 14.2).
fn with_recovery(record: Value) -> CryptoTexts {
    with_entries(|entries| {
        entries[0]["finality.roundsBySlot"] = json!(true);
        entries[0]["finality.fieldsFrom"] = json!(true);
        entries[0]["finality.rulesFrom"] = json!(true);
        entries[1] = json!({"height": 300, "protocolVersion": 2, "finality.recovery": record});
    })
}

fn record_of_53() -> Value {
    let validators: Vec<String> = (1..=53u8)
        .map(|byte| format!("{byte:02x}").repeat(32))
        .collect();
    json!({"round": 9, "setId": 2, "anchor": {"height": 40, "blockId": "11".repeat(32)},
           "validators": validators})
}

#[test]
fn a_recovery_record_passes_the_schema_and_loads_as_the_entry_s_record() {
    let files = crypto::parse(&with_recovery(record_of_53())).expect("the texts load");
    let records: Vec<_> = files.milestones.recoveries().collect();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].round(), records[0].set_id()), (9, 2));
    assert_eq!(records[0].validators().len(), 53);
    // The record is an event: the values in force do not hold it, and the entry's network key
    // still applies from the entry's first round opener (height 319 at 53 seats).
    assert_eq!(files.milestones.at(318).protocol_version, Some(1));
    assert_eq!(files.milestones.at(319).protocol_version, Some(2));
}

#[test]
fn the_schema_knows_the_members_of_a_recovery_record_and_their_shapes() {
    let mut extra = record_of_53();
    extra["extra"] = json!(1);
    let mut anchor_extra = record_of_53();
    anchor_extra["anchor"]["extra"] = json!(1);
    let mut null_round = record_of_53();
    null_round["round"] = json!(null);
    let mut anchor_number = record_of_53();
    anchor_number["anchor"] = json!(40);
    let mut validators_text = record_of_53();
    validators_text["validators"] = json!("11");
    for (record, path, problem) in [
        (extra, "finality.recovery.extra", KeyProblem::Unknown),
        (
            anchor_extra,
            "finality.recovery.anchor.extra",
            KeyProblem::Unknown,
        ),
        (null_round, "finality.recovery.round", KeyProblem::Null),
        (
            anchor_number,
            "finality.recovery.anchor",
            KeyProblem::Type("an object"),
        ),
        (
            validators_text,
            "finality.recovery.validators",
            KeyProblem::Type("a list"),
        ),
        (
            json!([]),
            "finality.recovery",
            KeyProblem::Type("an object"),
        ),
    ] {
        let (file, height, named, got) = key_problem(&with_recovery(record));
        assert_eq!(
            (file, height, named.as_str(), got),
            ("milestones.json", Some(300), path, problem)
        );
    }
}

#[test]
fn mainnet_never_inherits_the_testnet_vote_minimum() {
    fn meets_floor(file: &Value) -> bool {
        let milestones = file["milestones"].as_array().expect("milestones");
        let minimum = |row: &Value| row["vote"]["minEntries"].as_u64();
        milestones
            .iter()
            .any(|row| row["height"] == 1 && minimum(row) == Some(20))
            && milestones.iter().all(|row| {
                row.pointer("/vote/minEntries").is_none() || minimum(row).is_some_and(|n| n >= 20)
            })
    }

    let mut file = json!({"milestones": [entry(), {"height": 2}]});
    assert!(meets_floor(&file));
    file["milestones"][1]["vote"] = json!({"minEntries": 19});
    assert!(!meets_floor(&file));
    file["milestones"][1]["vote"]["minEntries"] = json!(20);
    file["milestones"][0]["vote"]["minEntries"] = json!(0);
    assert!(!meets_floor(&file));

    // Check the distribution file as soon as a mainnet profile is present.
    let profile = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("networks/mainnet");
    if profile.try_exists().unwrap() {
        let bytes = fs::read(profile.join("milestones.json")).unwrap();
        let actual = serde_json::from_slice(&bytes).unwrap();
        assert!(
            meets_floor(&actual),
            "mainnet vote.minEntries must start at 20 and never fall below it"
        );
    }
}
