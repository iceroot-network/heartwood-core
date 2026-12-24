//! The ceremony commands: a 53-validator rehearsal run through `genesis ceremony`, `request`,
//! `assemble` and `verify`, the seed files the request command writes, and the refusals of the
//! policy on well-formed requests.
//!
//! DRAFT: not approved for a public network. Every address, key and name is a synthetic value
//! derived from a label by SHA-256. The mapping test also edits a disposable decoded view. Other refusals come
//! from the content of a request that a command made with a valid signature, from a file that is
//! missing, or from a file with the wrong permissions. Cases that need an altered byte are kept on
//! a separate list of cases to run by hand.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use heartwood_cli::genesis::assemble::{Assembled, assemble};
use heartwood_cli::genesis::request::{AccountSource, RequestOptions, attach, ceremony, request};
use heartwood_cli::genesis::verify::verify;
use heartwood_cli::genesis::{GenesisCliError, RequestKind};
use heartwood_cli::network::DEVNET_SEEDS;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds};
use heartwood_crypto::transactions::public_key_of;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::signing::{self, AnySecretKey};
use heartwood_primitives::{Address, Hrp, hex};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const NONCE: [u8; 32] = [0x5a; 32];
const OTHER_NONCE: [u8; 32] = [0x6b; 32];
const POOLS: [&str; 6] = [
    "security",
    "developer",
    "participation",
    "campaigns",
    "reserve",
    "community",
];
const NETWORK: &str = r#"{"name": "iceroot-rehearsal", "chainId": 27668, "hrp": "tice", "genesisHash": null,
    "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
    "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#;

fn seed_bytes(label: &str) -> [u8; 32] {
    sha256(format!("heartwood-test-seed/ceremony/{label}").as_bytes())
}

fn secret(label: &str) -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed_bytes(label))))
}

fn address(label: &str) -> [u8; 32] {
    *Address::from_public_key(&public_key_of(&secret(label))).as_bytes()
}

fn raw_address(label: &str) -> [u8; 32] {
    sha256(format!("heartwood-test-address/ceremony/{label}").as_bytes())
}

fn flat(label: &str) -> String {
    label.replace('/', "_")
}

fn letter(index: usize) -> char {
    char::from(b'a' + u8::try_from(index).unwrap_or(0))
}

fn validator_name(index: usize) -> String {
    format!("validator{}{}", letter(index / 26), letter(index % 26))
}

fn write(path: &Path, text: &str, mode: u32) {
    fs::write(path, text).expect("a file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("its mode");
}

/// A directory of the test run, empty.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("genesis-ceremony-{}", std::process::id()))
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a directory");
    dir
}

/// The files of a signer: the account seed file and the public key files of a label's members.
fn key_files(keys: &Path, label: &str, members: usize) {
    write(
        &keys.join(format!("{}.seed", flat(label))),
        &format!("{}\n", hex::encode(&seed_bytes(label))),
        0o600,
    );
    for member in 0..members {
        let m = format!("{label}/member/{member}");
        write(
            &keys.join(format!("{}.pub", flat(&m))),
            &hex::encode(public_key_of(&secret(&m)).as_bytes()),
            0o644,
        );
    }
}

struct Rehearsal {
    root: PathBuf,
    inputs: PathBuf,
    out: PathBuf,
    assembled: Assembled,
}

impl Rehearsal {
    fn options(&self, kind: RequestKind, account: &str, out: &Path) -> RequestOptions {
        options(
            &self.root,
            kind,
            account,
            out,
            &self.root.join("ceremony.json"),
        )
    }
}

fn options(
    root: &Path,
    kind: RequestKind,
    account: &str,
    out: &Path,
    ceremony: &Path,
) -> RequestOptions {
    RequestOptions {
        network: root.join("network.json"),
        milestones: root.join("milestones.json"),
        ceremony: ceremony.to_path_buf(),
        kind,
        account: AccountSource::SeedFile(root.join("keys").join(format!("{}.seed", flat(account)))),
        nonce: 1,
        name: None,
        members: Vec::new(),
        threshold: 2,
        seeds_dir: None,
        out: out.to_path_buf(),
    }
}

fn milestones_text() -> String {
    let seeds = DevnetSeeds::parse(DEVNET_SEEDS).expect("the fixture");
    let text = devnet::milestones_json(&seeds, Hrp::Tice, 53).expect("milestones");
    let mut value: Value = serde_json::from_str(&text).expect("json");
    let mut donations: Vec<[u8; 32]> = ["donation/0", "donation/1"]
        .iter()
        .map(|l| address(&format!("{l}/account")))
        .collect();
    donations.sort();
    value["milestones"][0]["donations"] = donations
        .iter()
        .map(|a| json!({"address": Address::from_bytes(*a).to_text(Hrp::Tice), "basisPoints": 500}))
        .collect();
    value.to_string()
}

fn distribution_text() -> String {
    let pools: serde_json::Map<String, Value> = POOLS
        .iter()
        .map(|p| {
            (
                p.to_string(),
                json!(hex::encode(&address(&format!("pool/{p}/account")))),
            )
        })
        .collect();
    let one = 10u128.pow(18);
    let lines: Vec<Value> = [
        ("participation", "participant/0", 1_000_000u128),
        ("participation", "participant/1", 2_000_000),
        ("security", "hunter/0", 25_000),
        ("developer", "contributor/0", 10_000),
    ]
    .iter()
    .map(|(pool, who, whole)| {
        json!({"pool": pool, "recipient": hex::encode(&raw_address(who)),
               "amount": (whole * one).to_string()})
    })
    .collect();
    json!({"format": "heartwood-genesis-distribution/2",
           "status": "DRAFT: not approved for a public network",
           "pools": pools, "lines": lines})
    .to_string()
}

/// Make the keys and the call for requests of a ceremony in `root`, and every request of a
/// distribution genesis in `inputs/requests`.
fn prepare(root: &Path, nonce: [u8; 32]) {
    selftest::run().expect("self-test");
    let keys = root.join("keys");
    fs::create_dir_all(&keys).expect("keys");
    write(&root.join("network.json"), NETWORK, 0o644);
    write(&root.join("milestones.json"), &milestones_text(), 0o644);
    ceremony(
        &root.join("network.json"),
        &root.join("ceremony.json"),
        Some(nonce),
    )
    .expect("a ceremony");
    for pool in POOLS {
        key_files(&keys, &format!("pool/{pool}/account"), 0);
        key_files(&keys, &format!("pool/{pool}"), 3);
    }
    for donation in ["donation/0", "donation/1"] {
        key_files(&keys, &format!("{donation}/account"), 0);
        key_files(&keys, donation, 3);
    }
    for name in ["team-name/0", "team-name/1"] {
        key_files(&keys, name, 0);
    }
    for index in 0..53 {
        key_files(&keys, &format!("validator/{index}/account"), 0);
    }
    key_files(&keys, "stranger/account", 3);
    key_files(&keys, "stranger", 3);
}

fn run_requests(root: &Path, requests: &Path) {
    fs::create_dir_all(requests).expect("requests");
    let ceremony = root.join("ceremony.json");
    let keys = root.join("keys");
    let accounts: Vec<(String, String)> = POOLS
        .iter()
        .map(|p| (format!("pool/{p}"), format!("pool/{p}/account")))
        .chain(
            ["donation/0", "donation/1"]
                .iter()
                .map(|d| (d.to_string(), format!("{d}/account"))),
        )
        .collect();
    for (label, account) in accounts {
        let mut o = options(
            root,
            RequestKind::Conversion,
            &account,
            &requests.join(format!("conversion-{}.json", flat(&label))),
            &ceremony,
        );
        o.members = (0..3)
            .map(|m| keys.join(format!("{}.pub", flat(&format!("{label}/member/{m}")))))
            .collect();
        request(&o).expect("a conversion");
    }
    for (index, name) in ["iceroottesta", "heartwoodtestb"].iter().enumerate() {
        let account = format!("team-name/{index}");
        let mut o = options(
            root,
            RequestKind::Name,
            &account,
            &requests.join(format!("name-{index}.json")),
            &ceremony,
        );
        o.name = Some((*name).to_owned());
        request(&o).expect("a name");
    }
    for index in 0..53 {
        let account = format!("validator/{index}/account");
        let mut o = options(
            root,
            RequestKind::Validator,
            &account,
            &requests.join(format!("validator-{index:02}.json")),
            &ceremony,
        );
        o.name = Some(validator_name(index));
        o.seeds_dir = Some(root.join("seeds").join(format!("v{index:02}")));
        request(&o).expect("a validator request");
    }
}

fn rehearsal() -> &'static Rehearsal {
    static REHEARSAL: OnceLock<Rehearsal> = OnceLock::new();
    REHEARSAL.get_or_init(|| {
        let root = scratch("rehearsal");
        prepare(&root, NONCE);
        let inputs = root.join("inputs");
        run_requests(&root, &inputs.join("requests"));
        for name in ["network.json", "milestones.json", "ceremony.json"] {
            fs::copy(root.join(name), inputs.join(name)).expect("an input");
        }
        write(
            &inputs.join("distribution.json"),
            &distribution_text(),
            0o644,
        );
        let out = root.join("genesis");
        let assembled = assemble(&inputs, &out, "test").expect("the ceremony assembles");
        Rehearsal {
            root,
            inputs,
            out,
            assembled,
        }
    })
}

/// A copy of the rehearsal's inputs to change.
fn copy_inputs(name: &str) -> PathBuf {
    let from = &rehearsal().inputs;
    let to = scratch(name);
    for entry in fs::read_dir(from).expect("inputs") {
        let entry = entry.expect("an entry");
        if entry.path().is_dir() {
            fs::create_dir_all(to.join("requests")).expect("requests");
            for request in fs::read_dir(entry.path()).expect("requests") {
                let request = request.expect("a request");
                fs::copy(
                    request.path(),
                    to.join("requests").join(request.file_name()),
                )
                .expect("a copy");
            }
        } else {
            fs::copy(entry.path(), to.join(entry.file_name())).expect("a copy");
        }
    }
    to
}

fn code(result: Result<Assembled, GenesisCliError>) -> String {
    match result {
        Err(error) => error.code().to_owned(),
        Ok(_) => "accepted".to_owned(),
    }
}

// ---- the rehearsal --------------------------------------------------------------------------

#[test]
fn the_rehearsal_assembles_reproducibly_and_verifies() {
    let rehearsal = rehearsal();
    assert_eq!(rehearsal.assembled.transactions, 1 + 8 + 2 + 53);
    assert!(rehearsal.assembled.status.starts_with("DRAFT"));
    let again = assemble(&rehearsal.inputs, &scratch("again"), "another").expect("again");
    assert_eq!(again.genesis_hash, rehearsal.assembled.genesis_hash);
    for file in ["genesisBlock.json", "network.json"] {
        assert_eq!(
            fs::read(rehearsal.out.join(file)).expect("a file"),
            fs::read(again.out.join(file)).expect("a file"),
            "{file}"
        );
    }
    let found = verify(&rehearsal.inputs, &rehearsal.out).expect("it verifies");
    assert_eq!(found.genesis_hash, rehearsal.assembled.genesis_hash);
    assert_eq!(found.ceremony_id, rehearsal.assembled.ceremony_id);
    let pinned = fs::read_to_string(rehearsal.out.join("network.json")).expect("network");
    assert!(pinned.contains(&rehearsal.assembled.genesis_hash));
    let manifest = fs::read_to_string(rehearsal.out.join("genesis-manifest.json")).expect("m");
    for name in [
        "file/network.json",
        "file/distribution.json",
        "file/devnet-seeds.json",
    ] {
        assert!(manifest.contains(name), "{name}");
    }
}

#[test]
fn the_genesis_file_carries_the_draft_marking() {
    let text = fs::read_to_string(rehearsal().out.join("genesisBlock.json")).expect("genesis");
    let value: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(
        value["status"].as_str(),
        Some("DRAFT: not approved for a public network")
    );
}

/// The reference's answer for an inputs directory, and its exit status.
fn reference_answer(inputs: &Path) -> (Value, Option<i32>) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let output = std::process::Command::new("python3")
        .args(["-B", "-m", "idref.genesis", "distribution-dir"])
        .arg(inputs)
        .current_dir(format!("{root}/tools/idref"))
        .output()
        .expect("python3 runs");
    let answer: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("idref failed: {}", String::from_utf8_lossy(&output.stderr)));
    (answer, output.status.code())
}

#[test]
fn the_reference_reads_the_whole_milestone_entry_of_the_inputs() {
    // A legal milestone value the reference once left at its default: at most 2 keys in a multisig
    // account. The conversions of the rehearsal have 3 members, so both sides refuse them. The
    // command names the request file (`bad_input`); the reference gives the rule's own code.
    // (The file is written by the test, as the rehearsal's own milestones are.)
    let inputs = copy_inputs("two-keys-at-most");
    let mut value: Value = serde_json::from_str(&milestones_text()).expect("json");
    value["milestones"][0]["multisig.maxKeys"] = json!(2);
    write(&inputs.join("milestones.json"), &value.to_string(), 0o644);
    assert_eq!(
        code(assemble(&inputs, &scratch("out-two-keys"), "t")),
        "bad_input"
    );
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(1), "{answer}");
    assert!(answer["refusal"].is_string(), "{answer}");
}

#[test]
fn a_names_list_that_the_builder_does_not_know_is_refused_by_both_sides() {
    // The name rule of the milestones is the version of the banned-words list. The rehearsal's
    // milestones name version 2, which neither the builder nor the reference holds: both sides
    // refuse it with `unknown_version`.
    let inputs = copy_inputs("names-list-2");
    let mut value: Value = serde_json::from_str(&milestones_text()).expect("json");
    value["milestones"][0]["names.listVersion"] = json!(2);
    write(&inputs.join("milestones.json"), &value.to_string(), 0o644);
    assert_eq!(
        code(assemble(&inputs, &scratch("out-names-list-2"), "t")),
        "unknown_version"
    );
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(1), "{answer}");
    assert_eq!(
        answer["refusal"].as_str(),
        Some("unknown_version"),
        "{answer}"
    );
}

/// The rehearsal with a changed distribution file: `assemble` and the reference refuse it with the
/// code `expected`.
fn both_refuse_the_distribution(name: &str, expected: &str, change: impl FnOnce(&mut Value)) {
    let inputs = copy_inputs(name);
    let mut file: Value = serde_json::from_str(&distribution_text()).expect("json");
    change(&mut file);
    write(&inputs.join("distribution.json"), &file.to_string(), 0o644);
    let out = scratch(&format!("out-{name}"));
    assert_eq!(code(assemble(&inputs, &out, "t")), expected, "{name}");
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(1), "{name}: {answer}");
    assert_eq!(answer["refusal"], expected, "{name}");
}

/// The rehearsal with the text of the input `file` changed: `assemble` and the reference refuse it
/// as `bad_input`.
fn both_refuse_the_text(name: &str, file: &str, change: impl FnOnce(&str) -> String) {
    let inputs = copy_inputs(name);
    let text = fs::read_to_string(inputs.join(file)).expect("an input");
    let changed = change(&text);
    assert_ne!(changed, text, "{name}: the change applies");
    write(&inputs.join(file), &changed, 0o644);
    let out = scratch(&format!("out-{name}"));
    assert_eq!(code(assemble(&inputs, &out, "t")), "bad_input", "{name}");
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(1), "{name}: {answer}");
    assert_eq!(answer["refusal"], "bad_input", "{name}");
}

#[test]
fn a_name_given_twice_in_a_ceremony_file_is_refused_by_both_sides() {
    // A JSON parser keeps the last of a name given twice in one object, so such a file would be
    // built from other values than a reader from the top sees: both sides refuse it.
    let other = pool_account("other");
    both_refuse_the_text("twice-pool", "distribution.json", |text| {
        text.replacen(
            "\"pools\":{",
            &format!("\"pools\":{{\"developer\":{other},"),
            1,
        )
    });
    both_refuse_the_text("twice-lines", "distribution.json", |text| {
        let body = text.trim_end().strip_suffix('}').expect("an object");
        format!("{body},\"lines\":[]}}")
    });
    both_refuse_the_text("twice-amount", "distribution.json", |text| {
        text.replacen("\"amount\":", "\"amount\":\"1\",\"amount\":", 1)
    });
    both_refuse_the_text("twice-epoch", "ceremony.json", |text| {
        text.replacen('{', "{\"epoch\": 1,", 1)
    });
}

fn pool_account(key: &str) -> Value {
    json!(hex::encode(&address(&format!("pool/{key}/account"))))
}

#[test]
fn a_key_under_pools_that_is_not_a_pool_is_refused_by_both_sides() {
    // `pools` maps the pool keys of the file's version to accounts, and a line names one of them. A
    // key that names no pool is a file that does not describe what it says: `bad_input` on both
    // sides. `team` is a pool of format 1 only.
    for key in ["treasury", "team"] {
        both_refuse_the_distribution(&format!("pools-{key}"), "bad_input", |file| {
            file["pools"][key] = pool_account(key);
        });
        both_refuse_the_distribution(&format!("lines-{key}"), "bad_input", |file| {
            file["lines"][0]["pool"] = json!(key);
        });
    }
    // In format 1 the participation pool holds no account: an account for it is
    // `pool_account_unexpected` on both sides.
    both_refuse_the_distribution("format-1-held", "pool_account_unexpected", |file| {
        file["format"] = json!("heartwood-genesis-distribution/1");
        file["pools"]["team"] = pool_account("team");
    });
}

#[test]
fn a_format_that_names_no_version_is_refused_by_both_sides() {
    for (name, format) in [
        ("format-3", json!("heartwood-genesis-distribution/3")),
        ("format-null", Value::Null),
        ("format-list", json!([])),
        ("format-object", json!({})),
    ] {
        both_refuse_the_distribution(name, "bad_input", |file| file["format"] = format);
    }
}

#[test]
fn a_first_milestone_entry_without_a_consensus_key_is_refused_by_both_sides() {
    // The first entry of the milestones has to set every consensus key a genesis needs; the first
    // one missing, in the order of the table, is `missing_key`. The rehearsal's milestones without
    // `multisig.maxKeys` at height 1: the command and the reference give the same code.
    let inputs = copy_inputs("no-max-keys");
    let mut value: Value = serde_json::from_str(&milestones_text()).expect("json");
    value["milestones"][0]
        .as_object_mut()
        .expect("an entry")
        .remove("multisig.maxKeys");
    write(&inputs.join("milestones.json"), &value.to_string(), 0o644);
    assert_eq!(
        code(assemble(&inputs, &scratch("out-no-max-keys"), "t")),
        "missing_key"
    );
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(1), "{answer}");
    assert_eq!(answer["refusal"].as_str(), Some("missing_key"), "{answer}");
}

#[test]
fn the_reference_rebuilds_the_genesis_from_the_published_inputs() {
    // PROVISIONAL: the layout of the inputs directory is the ceremony commands' own. The reference
    // reads the same files `genesis verify` reads and gives the same block, hash and ceremony id.
    let rehearsal = rehearsal();
    let (answer, status) = reference_answer(&rehearsal.inputs);
    assert_eq!(answer.get("refusal"), None, "{answer}");
    assert_eq!(status, Some(0));
    let text = fs::read_to_string(rehearsal.out.join("genesisBlock.json")).expect("genesis");
    let published: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(answer["block"], published["block"]);
    assert_eq!(answer["genesisHash"], published["id"]);
    assert_eq!(answer["ceremonyId"], published["ceremonyId"]);
    assert_eq!(answer["transactions"], 1 + 8 + 2 + 53);
    assert_eq!(
        answer["genesisHash"].as_str(),
        Some(rehearsal.assembled.genesis_hash.as_str())
    );
}

#[test]
fn the_ceremony_file_names_the_id_and_a_different_nonce_is_a_different_ceremony() {
    let rehearsal = rehearsal();
    let text = fs::read_to_string(rehearsal.root.join("ceremony.json")).expect("ceremony");
    let value: Value = serde_json::from_str(&text).expect("json");
    let expected =
        signing::ceremony_id(27_668, "iceroot-rehearsal", 1_767_225_600, &NONCE).expect("an id");
    assert_eq!(value["ceremonyId"], hex::encode(&expected));
    let other = scratch("other-ceremony").join("ceremony.json");
    let made = ceremony(
        &rehearsal.root.join("network.json"),
        &other,
        Some(OTHER_NONCE),
    )
    .expect("another");
    assert_ne!(made.id, expected);
    // A ceremony file is never replaced.
    let again = ceremony(
        &rehearsal.root.join("network.json"),
        &other,
        Some(OTHER_NONCE),
    );
    assert_eq!(again.unwrap_err().code(), "exists");
}

// ---- the seed files ---------------------------------------------------------------------------

#[test]
fn a_validator_request_writes_two_private_seed_files_and_a_request_without_a_secret() {
    let rehearsal = rehearsal();
    let seeds = rehearsal.root.join("seeds").join("v07");
    assert_eq!(
        fs::metadata(&seeds).expect("dir").permissions().mode() & 0o777,
        0o700
    );
    let mut texts = Vec::new();
    for file in ["consensus.seed", "node.seed"] {
        let path = seeds.join(file);
        assert_eq!(
            fs::metadata(&path).expect("file").permissions().mode() & 0o777,
            0o600
        );
        let text = fs::read_to_string(&path).expect("a seed");
        assert_eq!(text.trim().len(), 64);
        assert!(text.trim().bytes().all(|b| b.is_ascii_hexdigit()));
        texts.push(text.trim().to_owned());
    }
    assert_ne!(texts[0], texts[1], "two fresh seeds");
    let request = fs::read_to_string(rehearsal.inputs.join("requests/validator-07.json"))
        .expect("the request");
    for seed in &texts {
        assert!(
            !request.contains(seed.as_str()),
            "a seed is in the request file"
        );
    }
    let account_seed = hex::encode(&seed_bytes("validator/7/account"));
    assert!(!request.contains(&account_seed));
    let value: Value = serde_json::from_str(&request).expect("json");
    let mut members: Vec<&str> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "ceremonyId",
            "format",
            "kind",
            "nonce",
            "sender",
            "transaction"
        ]
    );
}

#[test]
fn a_request_never_replaces_a_seed_file_or_a_request_file() {
    let rehearsal = rehearsal();
    let mut again = rehearsal.options(
        RequestKind::Validator,
        "validator/7/account",
        &scratch("replace").join("again.json"),
    );
    again.name = Some(validator_name(7));
    again.seeds_dir = Some(rehearsal.root.join("seeds").join("v07"));
    let before = fs::read(rehearsal.root.join("seeds/v07/consensus.seed")).expect("a seed");
    assert_eq!(request(&again).unwrap_err().code(), "exists");
    assert_eq!(
        fs::read(rehearsal.root.join("seeds/v07/consensus.seed")).expect("a seed"),
        before
    );
    assert!(!again.out.exists(), "no request was written");
    // A request file that exists stops the command before any seed is drawn or written.
    let mut taken = again.clone();
    let fresh = scratch("fresh-seeds").join("v");
    taken.seeds_dir = Some(fresh.clone());
    taken.out = rehearsal.inputs.join("requests/validator-07.json");
    assert_eq!(request(&taken).unwrap_err().code(), "exists");
    assert!(!fresh.exists(), "no seed directory was made");
}

#[test]
fn a_seed_file_others_can_reach_is_refused() {
    let rehearsal = rehearsal();
    let dir = scratch("modes");
    write(
        &dir.join("open.seed"),
        &format!("{}\n", hex::encode(&seed_bytes("open"))),
        0o644,
    );
    let mut open = rehearsal.options(RequestKind::Name, "stranger", &dir.join("name.json"));
    open.account = AccountSource::SeedFile(dir.join("open.seed"));
    open.name = Some("strangername".to_owned());
    assert_eq!(request(&open).unwrap_err().code(), "unsafe_file");
    // A directory for the seeds that others can enter.
    let roomy = dir.join("roomy");
    fs::create_dir(&roomy).expect("dir");
    fs::set_permissions(&roomy, fs::Permissions::from_mode(0o755)).expect("mode");
    let mut seeds = rehearsal.options(
        RequestKind::Validator,
        "stranger/account",
        &dir.join("validator.json"),
    );
    seeds.name = Some("strangervalid".to_owned());
    seeds.seeds_dir = Some(roomy);
    assert_eq!(request(&seeds).unwrap_err().code(), "unsafe_file");
}

#[test]
fn a_registration_takes_a_name_at_nonce_1_and_none_after_a_name() {
    let rehearsal = rehearsal();
    let dir = scratch("names");
    let mut nameless = rehearsal.options(
        RequestKind::Validator,
        "stranger/account",
        &dir.join("v.json"),
    );
    nameless.seeds_dir = Some(dir.join("s"));
    assert_eq!(request(&nameless).unwrap_err().code(), "bad_input");
    assert!(!dir.join("s").exists(), "nothing was written");
    let mut held = nameless.clone();
    held.nonce = 2;
    held.name = Some("strangervalid".to_owned());
    assert_eq!(request(&held).unwrap_err().code(), "bad_input");
}

// ---- the wallet path ----------------------------------------------------------------------------

#[test]
fn a_wallet_signs_the_registration_and_attach_checks_its_signature() {
    let rehearsal = rehearsal();
    let dir = scratch("wallet");
    let public = dir.join("account.pub");
    write(
        &public,
        &hex::encode(public_key_of(&secret("stranger/account")).as_bytes()),
        0o644,
    );
    let mut asked = rehearsal.options(
        RequestKind::Validator,
        "stranger/account",
        &dir.join("unsigned.json"),
    );
    asked.account = AccountSource::PublicKeyFile(public);
    asked.name = Some("walletvalidator".to_owned());
    asked.seeds_dir = Some(dir.join("seeds"));
    let made = request(&asked).expect("an unsigned registration");
    assert!(made.unsigned);
    assert_eq!(made.seeds.len(), 2);
    let unsigned: Value =
        serde_json::from_str(&fs::read_to_string(&made.out).expect("file")).expect("json");
    let message = hex::decode(unsigned["signingMessage"].as_str().expect("message")).expect("hex");
    // The wallet: the account's key signs the message it is shown.
    let wallet = |label: &str| {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new(seed_bytes(label)));
        heartwood_primitives::mldsa::sign_hedged(&seed, &message).expect("a signature")
    };
    let signature = wallet("stranger/account");
    write(
        &dir.join("signature.hex"),
        &hex::encode(signature.as_bytes()),
        0o644,
    );
    let attached = attach(
        &rehearsal.root.join("network.json"),
        &rehearsal.root.join("milestones.json"),
        &rehearsal.root.join("ceremony.json"),
        &made.out,
        &dir.join("signature.hex"),
        &dir.join("request.json"),
    )
    .expect("attached");
    assert!(!attached.unsigned);
    let request_text = fs::read_to_string(dir.join("request.json")).expect("request");
    let value: Value = serde_json::from_str(&request_text).expect("json");
    assert_eq!(value["kind"], "validator");
    // A valid signature by a key that is not the account's is refused.
    let wrong = wallet("stranger/other");
    write(
        &dir.join("wrong.hex"),
        &hex::encode(wrong.as_bytes()),
        0o644,
    );
    let refused = attach(
        &rehearsal.root.join("network.json"),
        &rehearsal.root.join("milestones.json"),
        &rehearsal.root.join("ceremony.json"),
        &made.out,
        &dir.join("wrong.hex"),
        &dir.join("request2.json"),
    );
    assert_eq!(refused.unwrap_err().code(), "bad_input");
    assert!(!dir.join("request2.json").exists());
}

// ---- the refusals ---------------------------------------------------------------------------------

#[test]
fn a_request_signed_for_another_ceremony_is_refused() {
    let rehearsal = rehearsal();
    let elsewhere = scratch("elsewhere");
    let other = elsewhere.join("ceremony.json");
    ceremony(
        &rehearsal.root.join("network.json"),
        &other,
        Some(OTHER_NONCE),
    )
    .expect("another");
    let inputs = copy_inputs("wrong-ceremony");
    let mut o = options(
        &rehearsal.root,
        RequestKind::Validator,
        "validator/3/account",
        &elsewhere.join("v.json"),
        &other,
    );
    o.name = Some(validator_name(3));
    o.seeds_dir = Some(elsewhere.join("seeds"));
    request(&o).expect("a request for the other ceremony");
    fs::copy(
        elsewhere.join("v.json"),
        inputs.join("requests/validator-03.json"),
    )
    .expect("swap");
    assert_eq!(
        code(assemble(&inputs, &scratch("out-wrong"), "t")),
        "wrong_ceremony"
    );
}

#[test]
fn a_missing_donation_conversion_or_one_of_another_account_is_refused() {
    let rehearsal = rehearsal();
    let missing = copy_inputs("no-donation");
    fs::remove_file(missing.join("requests/conversion-donation_1.json")).expect("remove");
    assert_eq!(
        code(assemble(&missing, &scratch("out-missing"), "t")),
        "conversion_missing"
    );
    let extra = copy_inputs("extra-conversion");
    let mut o = rehearsal.options(
        RequestKind::Conversion,
        "stranger/account",
        &extra.join("requests/conversion-stranger.json"),
    );
    o.members = (0..3)
        .map(|m| rehearsal.root.join(format!("keys/stranger_member_{m}.pub")))
        .collect();
    request(&o).expect("a well-formed conversion");
    assert_eq!(
        code(assemble(&extra, &scratch("out-extra"), "t")),
        "conversion_extra"
    );
}

#[test]
fn a_donation_conversion_that_is_not_two_of_three_is_refused() {
    let rehearsal = rehearsal();
    let inputs = copy_inputs("one-of-three");
    let at = inputs.join("requests/conversion-donation_0.json");
    fs::remove_file(&at).expect("remove");
    let mut o = rehearsal.options(RequestKind::Conversion, "donation/0/account", &at);
    o.members = (0..3)
        .map(|m| {
            rehearsal
                .root
                .join(format!("keys/donation_0_member_{m}.pub"))
        })
        .collect();
    o.threshold = 1;
    request(&o).expect("a 1-of-3 conversion");
    assert_eq!(
        code(assemble(&inputs, &scratch("out-one"), "t")),
        "conversion_threshold"
    );
}

#[test]
fn a_key_on_the_exclusion_list_is_refused() {
    let rehearsal = rehearsal();
    let inputs = copy_inputs("excluded");
    // The consensus key of validator 9, from the seed file its request wrote.
    let text = fs::read_to_string(rehearsal.root.join("seeds/v09/consensus.seed")).expect("seed");
    let bytes = hex::decode_array::<32>(text.trim()).expect("a seed");
    let key = public_key_of(&AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(
        Zeroizing::new(bytes),
    )));
    write(
        &inputs.join("exclusion.json"),
        &json!({"format": "heartwood-genesis-exclusion/1",
                "keyIds": [hex::encode(&key.key_id().0)], "addresses": []})
        .to_string(),
        0o644,
    );
    assert_eq!(
        code(assemble(&inputs, &scratch("out-excluded"), "t")),
        "excluded_key"
    );
    // An address on the list: a bound participant's.
    write(
        &inputs.join("exclusion.json"),
        &json!({"format": "heartwood-genesis-exclusion/1",
                "keyIds": [], "addresses": [hex::encode(&raw_address("participant/1"))]})
        .to_string(),
        0o644,
    );
    assert_eq!(
        code(assemble(&inputs, &scratch("out-excluded-2"), "t")),
        "excluded_key"
    );
}

#[test]
fn a_key_of_the_public_development_seed_fixture_is_refused() {
    let rehearsal = rehearsal();
    let seeds = DevnetSeeds::parse(DEVNET_SEEDS).expect("the fixture");
    let inputs = copy_inputs("fixture-key");
    let keys = scratch("fixture-keys");
    write(
        &keys.join("fixture.seed"),
        &format!("{}\n", hex::encode(&seeds.accounts[0].seed)),
        0o600,
    );
    let mut o = rehearsal.options(
        RequestKind::Name,
        "stranger",
        &inputs.join("requests/name-1.json"),
    );
    o.account = AccountSource::SeedFile(keys.join("fixture.seed"));
    o.name = Some("heartwoodtestb".to_owned());
    fs::remove_file(&o.out).expect("remove");
    request(&o).expect("a name from a fixture account");
    assert_eq!(
        code(assemble(&inputs, &scratch("out-fixture"), "t")),
        "devnet_fixture_key"
    );
}

/// The refusal of `assemble` over `inputs`, which `verify` against the genesis the rehearsal
/// published must give too: the same policy is judged again before the bytes are compared.
fn assemble_and_verify_refuse(inputs: &Path, tag: &str, expected: &str) {
    assert_eq!(
        code(assemble(inputs, &scratch(&format!("out-{tag}")), "t")),
        expected,
        "assemble"
    );
    let error = verify(inputs, &rehearsal().out).expect_err("verify refuses what assemble refuses");
    assert_eq!(error.code(), expected, "verify: {error}");
}

#[test]
fn verify_refuses_a_request_signed_for_another_ceremony_like_assemble() {
    let rehearsal = rehearsal();
    let elsewhere = scratch("verify-elsewhere");
    let other = elsewhere.join("ceremony.json");
    ceremony(
        &rehearsal.root.join("network.json"),
        &other,
        Some(OTHER_NONCE),
    )
    .expect("another");
    let inputs = copy_inputs("verify-wrong-ceremony");
    let mut o = options(
        &rehearsal.root,
        RequestKind::Validator,
        "validator/3/account",
        &elsewhere.join("v.json"),
        &other,
    );
    o.name = Some(validator_name(3));
    o.seeds_dir = Some(elsewhere.join("seeds"));
    request(&o).expect("a request for the other ceremony");
    fs::copy(
        elsewhere.join("v.json"),
        inputs.join("requests/validator-03.json"),
    )
    .expect("swap");
    assemble_and_verify_refuse(&inputs, "verify-wrong", "wrong_ceremony");
}

#[test]
fn verify_refuses_a_key_on_the_exclusion_list_like_assemble() {
    let rehearsal = rehearsal();
    let inputs = copy_inputs("verify-excluded");
    let text = fs::read_to_string(rehearsal.root.join("seeds/v09/consensus.seed")).expect("seed");
    let bytes = hex::decode_array::<32>(text.trim()).expect("a seed");
    let key = public_key_of(&AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(
        Zeroizing::new(bytes),
    )));
    write(
        &inputs.join("exclusion.json"),
        &json!({"format": "heartwood-genesis-exclusion/1",
                "keyIds": [hex::encode(&key.key_id().0)], "addresses": []})
        .to_string(),
        0o644,
    );
    assemble_and_verify_refuse(&inputs, "verify-excluded-key", "excluded_key");
    write(
        &inputs.join("exclusion.json"),
        &json!({"format": "heartwood-genesis-exclusion/1",
                "keyIds": [], "addresses": [hex::encode(&raw_address("participant/1"))]})
        .to_string(),
        0o644,
    );
    assemble_and_verify_refuse(&inputs, "verify-excluded-address", "excluded_key");
}

#[test]
fn verify_refuses_a_validator_key_equal_to_an_account_key_like_assemble() {
    let rehearsal = rehearsal();
    let inputs = copy_inputs("verify-account-key");
    // A name request whose sender is the account of validator 9's consensus seed: the account
    // key of the inputs is then the validator's consensus key.
    let mut o = rehearsal.options(
        RequestKind::Name,
        "stranger",
        &inputs.join("requests/name-2.json"),
    );
    o.account = AccountSource::SeedFile(rehearsal.root.join("seeds/v09/consensus.seed"));
    o.name = Some("heartwoodtestc".to_owned());
    request(&o).expect("a name from the account of a consensus key");
    assemble_and_verify_refuse(&inputs, "verify-account", "key_equals_account_key");
}

#[test]
fn a_verify_against_other_inputs_differs() {
    let rehearsal = rehearsal();
    let inputs = copy_inputs("other-validator");
    let at = inputs.join("requests/validator-05.json");
    fs::remove_file(&at).expect("remove");
    let mut o = rehearsal.options(RequestKind::Validator, "validator/5/account", &at);
    o.name = Some(validator_name(5));
    o.seeds_dir = Some(scratch("other-seeds").join("v"));
    request(&o).expect("a new request with fresh keys");
    let error = verify(&inputs, &rehearsal.out).unwrap_err();
    assert_eq!(error.code(), "genesis_mismatch", "{error}");
}

#[test]
fn a_failed_request_leaves_no_seed_file_and_no_directory() {
    let rehearsal = rehearsal();
    let dir = scratch("failed");
    // The request file cannot be made: its directory does not exist.
    let mut lost = rehearsal.options(
        RequestKind::Validator,
        "stranger/account",
        &dir.join("missing-dir").join("request.json"),
    );
    lost.name = Some("strangervalid".to_owned());
    lost.seeds_dir = Some(dir.join("seeds"));
    assert_eq!(request(&lost).unwrap_err().code(), "io");
    assert!(!dir.join("seeds").exists(), "no seed directory is left");
    // The same with a seed directory whose parents did not exist: none of them is left.
    lost.seeds_dir = Some(dir.join("a").join("b").join("seeds"));
    assert_eq!(request(&lost).unwrap_err().code(), "io");
    assert!(!dir.join("a").exists(), "no parent directory is left");
    // A name the rules refuse: judged before anything is written.
    let mut bad = lost.clone();
    bad.out = dir.join("request.json");
    bad.name = Some("Not A Name".to_owned());
    assert_eq!(request(&bad).unwrap_err().code(), "bad_input");
    assert!(!dir.join("seeds").exists());
    assert!(!dir.join("request.json").exists());
}

#[test]
fn a_request_reads_the_milestones_with_the_asset_release_s_rules_for_the_network_s_chain_id() {
    selftest::run().expect("self-test");
    let root = scratch("release-rules");
    fs::create_dir_all(root.join("keys")).expect("keys");
    key_files(&root.join("keys"), "stranger/account", 0);
    write(&root.join("network.json"), NETWORK, 0o644);
    ceremony(
        &root.join("network.json"),
        &root.join("ceremony.json"),
        Some(NONCE),
    )
    .expect("a ceremony");
    // A first entry that turns time locks on without `seedbed.assets`: the identity release's
    // loader takes such a file, the asset release refuses it (`feature_dependency`), and so does
    // the request, before anything is written.
    let mut value: Value = serde_json::from_str(&milestones_text()).expect("json");
    value["milestones"][0]["seedbed.timeLocks"] = json!(true);
    let text = value.to_string();
    heartwood_crypto::Milestones::load(&text, Hrp::Tice)
        .expect("the identity release's loader takes the file");
    write(&root.join("milestones.json"), &text, 0o644);
    let mut o = options(
        &root,
        RequestKind::Validator,
        "stranger/account",
        &root.join("request.json"),
        &root.join("ceremony.json"),
    );
    o.name = Some("strangervalid".to_owned());
    o.seeds_dir = Some(root.join("seeds"));
    let error = request(&o).unwrap_err();
    assert_eq!(error.code(), "bad_input", "{error}");
    let said = error.to_string();
    assert!(
        said.contains("milestones.json: feature_dependency"),
        "{said}"
    );
    assert!(
        said.contains("seedbed.timeLocks needs seedbed.assets"),
        "{said}"
    );
    assert!(!root.join("seeds").exists(), "no seed directory is left");
    assert!(!root.join("request.json").exists(), "no request is written");
    // The same request over the file without the key is made.
    fs::remove_file(root.join("milestones.json")).expect("removed");
    write(&root.join("milestones.json"), &milestones_text(), 0o644);
    request(&o).expect("a validator request");
    assert!(root.join("request.json").exists());
    assert!(root.join("seeds").join("consensus.seed").exists());
}

#[test]
fn files_a_tool_leaves_beside_the_inputs_are_not_inputs() {
    let inputs = copy_inputs("dot-files");
    write(&inputs.join(".DS_Store"), "x", 0o644);
    write(&inputs.join("requests/.gitkeep"), "", 0o644);
    let again = assemble(&inputs, &scratch("out-dot"), "t").expect("assembles");
    assert_eq!(again.genesis_hash, rehearsal().assembled.genesis_hash);
}

#[test]
fn a_file_that_is_not_an_input_is_refused() {
    let misnamed = copy_inputs("misnamed-exclusion");
    write(
        &misnamed.join("exclusions.json"),
        r#"{"format": "heartwood-genesis-exclusion/1", "keyIds": [], "addresses": []}"#,
        0o644,
    );
    let error = assemble(&misnamed, &scratch("out-misnamed"), "t").unwrap_err();
    assert_eq!(error.code(), "bad_input");
    assert!(error.to_string().contains("exclusions.json"));
    let stray = copy_inputs("stray-request");
    fs::copy(
        stray.join("requests/name-0.json"),
        stray.join("requests/name-0.json.bak"),
    )
    .expect("a copy");
    let error = assemble(&stray, &scratch("out-stray"), "t").unwrap_err();
    assert_eq!(error.code(), "bad_input");
    assert!(error.to_string().contains("name-0.json.bak"));
}

#[test]
fn an_output_directory_that_holds_anything_or_is_a_link_is_refused() {
    let rehearsal = rehearsal();
    let full = scratch("out-full");
    write(&full.join("keep.txt"), "mine", 0o644);
    assert_eq!(code(assemble(&rehearsal.inputs, &full, "t")), "exists");
    assert_eq!(
        fs::read_to_string(full.join("keep.txt")).expect("kept"),
        "mine"
    );
    let link = scratch("out-link").join("link");
    std::os::unix::fs::symlink(&full, &link).expect("a link");
    assert_eq!(code(assemble(&rehearsal.inputs, &link, "t")), "exists");
}

#[test]
fn a_missing_input_is_named() {
    let inputs = copy_inputs("no-distribution");
    fs::remove_file(inputs.join("distribution.json")).expect("remove");
    let error = assemble(&inputs, &scratch("out-none"), "t").unwrap_err();
    assert_eq!(error.code(), "io");
    assert!(error.to_string().contains("distribution.json"));
}

#[test]
fn distinct_pools_share_one_credit_and_the_manifest_binds_its_sources() {
    let inputs = copy_inputs("shared-recipient");
    let path = inputs.join("distribution.json");
    let mut plan: Value = serde_json::from_str(&distribution_text()).unwrap();
    let shared = plan["lines"][0]["recipient"].clone();
    plan["lines"][2]["recipient"] = shared.clone();
    let recipient = Address::from_bytes(raw_address("participant/0")).to_text(Hrp::Tice);
    let out = scratch("shared-output");
    write(&path, &plan.to_string(), 0o644);
    let built = assemble(&inputs, &out, "test").expect("two sources");
    verify(&inputs, &out).unwrap();
    let (answer, status) = reference_answer(&inputs);
    assert_eq!(status, Some(0), "{answer}");
    assert_eq!(answer["genesisHash"], built.genesis_hash);
    let block = out.join("genesisBlock.json");
    let mut doc: Value = serde_json::from_slice(&fs::read(&block).unwrap()).unwrap();
    assert_eq!(doc["block"], answer["block"]);
    let credits: Vec<_> = doc["view"]["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tx| tx["lines"].as_array())
        .flatten()
        .collect();
    let one = 10u128.pow(18);
    let paid = |address: &str| {
        let rows: Vec<_> = credits
            .iter()
            .filter(|c| c["recipient"] == address)
            .collect();
        assert_eq!(rows.len(), 1);
        rows[0]["amount"].as_str().unwrap().parse::<u128>().unwrap()
    };
    let pool =
        |key: &str| Address::from_bytes(address(&format!("pool/{key}/account"))).to_text(Hrp::Tice);
    assert_eq!(paid(&recipient), 1_025_000 * one);
    assert_eq!(paid(&pool("security")), 29_975_000 * one);
    assert_eq!(paid(&pool("participation")), 17_000_000 * one);
    assert_eq!(paid(&pool("reserve")), 10_000_000 * one);
    assert_eq!(
        credits
            .iter()
            .map(|c| c["amount"].as_str().unwrap().parse::<u128>().unwrap())
            .sum::<u128>(),
        10u128.pow(26)
    );
    assert_eq!(
        doc["view"]["entitlements"][&recipient],
        json!([
            {"line": 0, "pool": "participation", "amount": (1_000_000 * one).to_string()},
            {"line": 2, "pool": "security", "amount": (25_000 * one).to_string()}
        ])
    );
    plan["lines"].as_array_mut().unwrap().reverse();
    write(&path, &plan.to_string(), 0o644);
    assert_eq!(
        assemble(&inputs, &scratch("reversed-output"), "test")
            .unwrap()
            .genesis_hash,
        built.genesis_hash
    );
    assert!(verify(&inputs, &out).is_err());
    plan["lines"].as_array_mut().unwrap().reverse();
    write(&path, &plan.to_string(), 0o644);
    doc["view"]["entitlements"][&recipient][0]["amount"] = json!("1");
    write(
        &block,
        &(serde_json::to_string_pretty(&doc).unwrap() + "\n"),
        0o644,
    );
    assert_eq!(
        verify(&inputs, &out).unwrap_err().code(),
        "genesis_mismatch"
    );
    plan["lines"][2]["pool"] = json!("participation");
    write(&path, &plan.to_string(), 0o644);
    assert_eq!(
        code(assemble(&inputs, &scratch("duplicated-source"), "test")),
        "not_increasing"
    );
    assert_eq!(reference_answer(&inputs).0["refusal"], "not_increasing");
}
