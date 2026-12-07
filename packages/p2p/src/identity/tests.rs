//! The node key file: what it holds, what it refuses, and the registration check.

use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

/// The id of the key of the seed made of the byte `n`, with the seed's own digits.
fn made(n: u8) -> (KeyId, String) {
    let seed = MlDsaSeed::from_bytes(filled(Default::default(), &[n; 32]));
    (seed.public_key().key_id(), hex::encode(&[n; 32]))
}

fn text(n: u8) -> String {
    let (id, seed) = made(n);
    serde_json::json!({"format": FORMAT, "seed": seed, "keyId": hex::encode(&id.0)}).to_string()
}

fn parsed(text: &str) -> Result<NodeKey, NodeKeyError> {
    parse(text.as_bytes(), Path::new("node-key.json"))
}

fn reason(text: &str) -> &'static str {
    match parsed(text) {
        Err(NodeKeyError::Malformed { reason, .. }) => reason,
        other => panic!("{other:?}"),
    }
}

/// A configuration directory of a test's own, removed when dropped.
struct Config(PathBuf);

impl Config {
    fn new(name: &str) -> Config {
        let dir =
            std::env::temp_dir().join(format!("heartwood-node-key-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Config(dir)
    }

    fn write(&self, text: &str, mode: u32) {
        let file = path(&self.0);
        let _ = fs::remove_file(&file);
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_node_key_file_gives_the_key_and_the_id_the_registrations_name() {
    let key = parsed(&text(0xab)).unwrap();
    let (id, _) = made(0xab);
    assert_eq!(key.key_id(), id);
    assert_eq!(key.public().key_id(), id);
    assert_eq!(key.seed().public_key(), *key.public());
    // The seed is not in what Debug shows.
    assert!(!format!("{key:?}").contains(&made(0xab).1));
}

#[test]
fn a_file_that_is_not_exactly_a_node_key_file_is_refused() {
    let (id, seed) = made(0xab);
    let other = made(0xcd).0;
    let with = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value: serde_json::Value = serde_json::from_str(&text(0xab)).unwrap();
        edit(&mut value);
        value.to_string()
    };
    assert_eq!(
        reason(&with(&|v| v["keyId"] = hex::encode(&other.0).into())),
        "the seed does not make the key id it names"
    );
    assert_eq!(
        reason(&with(&|v| v["extra"] = 1.into())),
        "it may hold only format, seed and keyId"
    );
    assert_eq!(
        reason(&with(&|v| v["format"] = "heartwood-node-key/2".into())),
        "its format is not a node key file's"
    );
    assert_eq!(
        reason(&with(&|v| v["seed"] = seed[..62].into())),
        "a member is not 64 digits"
    );
    assert_eq!(
        reason(&with(&|v| v["seed"] = seed.to_uppercase().into())),
        "a member is not in lowercase"
    );
    assert_eq!(
        reason(&with(
            &|v| v["keyId"] = hex::encode(&id.0).to_uppercase().into()
        )),
        "a member is not in lowercase"
    );
    assert_eq!(
        reason(&with(&|v| v["seed"] = 5.into())),
        "a member is not text"
    );
    assert_eq!(reason("[]"), "it is not a JSON object");
    assert_eq!(reason("{"), "it is not JSON");
    assert_eq!(
        reason(&" ".repeat(usize::try_from(MAX_FILE).unwrap() + 1)),
        "it is longer than a node key file can be"
    );
}

#[test]
fn no_byte_of_a_file_makes_the_decoder_panic() {
    let text = text(0xab);
    let bytes = text.as_bytes();
    for at in 0..bytes.len() {
        for change in [0u8, b'"', b'{', 0xff, b'0'] {
            let mut copy = bytes.to_vec();
            copy[at] = change;
            let _ = parse(&copy, Path::new("f"));
        }
        assert!(parse(&bytes[..at], Path::new("f")).is_err());
    }
}

#[test]
fn a_private_file_loads_and_one_others_can_reach_is_refused() {
    let config = Config::new("modes");
    for mode in [0o600, 0o400] {
        config.write(&text(0xab), mode);
        assert!(load(&config.0).is_ok(), "{mode:o}");
    }
    for mode in [
        0o640, 0o620, 0o604, 0o602, 0o610, 0o660, 0o644, 0o666, 0o070, 0o007,
    ] {
        config.write(&text(0xab), mode);
        assert!(
            matches!(load(&config.0), Err(NodeKeyError::Unsafe(_))),
            "{mode:o}"
        );
    }
}

#[test]
fn a_missing_file_a_link_and_a_directory_in_its_place_are_refused() {
    let config = Config::new("places");
    assert!(matches!(load(&config.0), Err(NodeKeyError::Missing(_))));
    let real = config.0.join("real.json");
    fs::write(&real, text(0xab)).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&real, path(&config.0)).unwrap();
    assert!(matches!(load(&config.0), Err(NodeKeyError::Unsafe(_))));
    fs::remove_file(path(&config.0)).unwrap();
    fs::create_dir(path(&config.0)).unwrap();
    fs::set_permissions(path(&config.0), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(load(&config.0), Err(NodeKeyError::Unsafe(_))));
    fs::remove_dir(path(&config.0)).unwrap();
    config.write("not json", 0o600);
    assert!(matches!(
        load(&config.0),
        Err(NodeKeyError::Malformed { .. })
    ));
}

#[test]
fn two_validators_on_one_relay_register_its_one_key_and_the_check_passes() {
    let key = parsed(&text(0xab)).unwrap();
    let mine = key.key_id();
    let other = made(0xcd).0;
    // Each hosted validator registered the relay's key (each with a proof of its own).
    assert_eq!(check_registered(&key, &[mine, mine]), Ok(()));
    // At least one hosted validator registered it: the others may have another or none.
    assert_eq!(check_registered(&key, &[other, mine]), Ok(()));
    // None did, or no hosted validator has a node key.
    assert_eq!(
        check_registered(&key, &[other]),
        Err(NodeKeyError::NotRegistered(mine))
    );
    assert_eq!(
        check_registered(&key, &[]),
        Err(NodeKeyError::NotRegistered(mine))
    );
    let line = NodeKeyError::NotRegistered(mine).to_string();
    assert!(line.contains(&hex::encode(&mine.0)), "{line}");
}

#[test]
fn a_file_replaced_between_the_check_and_the_open_or_after_it_is_refused() {
    let config = Config::new("swapped");
    let other = config.0.join("other.json");
    let place = |text: &str| {
        fs::write(&other, text).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    };
    // Nothing changes: the key loads.
    config.write(&text(0xab), 0o600);
    assert!(load_with(&config.0, None, &mut || {}, &mut || {}).is_ok());
    // Another file is renamed over it before the open, or after.
    place(&text(0xcd));
    let rename = || fs::rename(&other, path(&config.0)).unwrap();
    let swapped = load_with(&config.0, None, &mut { rename }, &mut || {});
    assert!(
        matches!(swapped, Err(NodeKeyError::Unsafe(_))),
        "{swapped:?}"
    );
    config.write(&text(0xab), 0o600);
    place(&text(0xcd));
    let rename = || fs::rename(&other, path(&config.0)).unwrap();
    let swapped = load_with(&config.0, None, &mut || {}, &mut { rename });
    assert!(
        matches!(swapped, Err(NodeKeyError::Unsafe(_))),
        "{swapped:?}"
    );
    // A link takes its place before the open.
    config.write(&text(0xab), 0o600);
    place(&text(0xcd));
    let link = || {
        fs::remove_file(path(&config.0)).unwrap();
        symlink(&other, path(&config.0)).unwrap();
    };
    let swapped = load_with(&config.0, None, &mut { link }, &mut || {});
    assert!(
        matches!(swapped, Err(NodeKeyError::Unsafe(_))),
        "{swapped:?}"
    );
    // Its mode opens up between the check and the open.
    config.write(&text(0xab), 0o600);
    let open_up =
        || fs::set_permissions(path(&config.0), fs::Permissions::from_mode(0o640)).unwrap();
    let swapped = load_with(&config.0, None, &mut { open_up }, &mut || {});
    assert!(
        matches!(swapped, Err(NodeKeyError::Unsafe(_))),
        "{swapped:?}"
    );
    // A directory with a private mode is no file.
    fs::remove_file(path(&config.0)).unwrap();
    fs::create_dir(path(&config.0)).unwrap();
    fs::set_permissions(path(&config.0), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(load(&config.0), Err(NodeKeyError::Unsafe(_))));
}

#[test]
fn a_pipe_put_in_the_files_place_after_the_check_is_refused_and_does_not_hang_the_open() {
    let config = Config::new("pipe");
    config.write(&text(1), 0o600);
    let file = path(&config.0);
    let (sender, receiver) = std::sync::mpsc::channel();
    let dir = config.0.clone();
    std::thread::spawn(move || {
        let swap = || {
            fs::remove_file(&file).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&file).status();
            assert!(made.unwrap().success());
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        };
        let _ = sender.send(load_with(&dir, None, &mut { swap }, &mut || {}).map(|_| ()));
    });
    let outcome = receiver.recv_timeout(std::time::Duration::from_secs(20));
    assert!(
        matches!(outcome, Ok(Err(NodeKeyError::Unsafe(_)))),
        "{outcome:?}"
    );
}

#[test]
fn a_document_followed_by_anything_but_white_space_and_a_bad_member_are_refused() {
    let good = text(0xab);
    assert!(parsed(&good).is_ok());
    assert!(parsed(&format!("{good} \t\r\n")).is_ok());
    for after in ["x", "{}", ","] {
        assert_eq!(reason(&format!("{good}{after}")), "it is not JSON");
    }
    let (id, seed) = made(0xab);
    let with = |seed: &str, id: &str| {
        serde_json::json!({"format": FORMAT, "seed": seed, "keyId": id}).to_string()
    };
    let id = hex::encode(&id.0);
    assert_eq!(
        reason(&with(&format!("{seed}zz"), &id)),
        "a member is not 64 digits"
    );
    assert_eq!(reason(&with(&seed, "00")), "a member is not 64 digits");
    assert_eq!(
        reason(&with(&seed.to_uppercase(), &id)),
        "a member is not in lowercase"
    );
}

fn sealed_text(name: &str, n: u8) -> String {
    let (id, _) = made(n);
    serde_json::json!({"format": FORMAT, "keystore": name, "keyId": hex::encode(&id.0)}).to_string()
}

#[test]
fn a_file_may_name_the_encrypted_key_file_that_holds_the_seed() {
    let path = Path::new("node-key.json");
    let (id, _) = made(0xab);
    let stored = parse_stored(sealed_text("node.key", 0xab).as_bytes(), path, None).unwrap();
    match stored {
        Stored::Sealed(sealed) => assert_eq!(
            sealed,
            Sealed {
                keystore: "node.key".to_owned(),
                key_id: id,
            }
        ),
        other => panic!("{other:?}"),
    }
    // A reader of the plaintext form says what the file is.
    assert!(matches!(
        parse(sealed_text("node.key", 0xab).as_bytes(), path),
        Err(NodeKeyError::Sealed(_))
    ));
    // The sealed form is judged by its own members.
    let sealed_reason = |text: &str| match parse_stored(text.as_bytes(), path, None) {
        Err(NodeKeyError::Malformed { reason, .. }) => reason,
        other => panic!("{other:?}"),
    };
    let with = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value: serde_json::Value =
            serde_json::from_str(&sealed_text("node.key", 1)).unwrap();
        edit(&mut value);
        value.to_string()
    };
    assert_eq!(
        sealed_reason(&with(&|v| v["seed"] = "00".into())),
        "it may hold only format, keystore and keyId"
    );
    assert_eq!(
        sealed_reason(&with(&|v| v["keystore"] = 5.into())),
        "a member is not text"
    );
    assert_eq!(
        sealed_reason(&with(&|v| v["keystore"] = "".into())),
        "the key file's name is not a plain file name"
    );
    for bad in [
        "../x",
        "/etc/x",
        "a/b",
        ".hidden",
        "..",
        "a b",
        "x\u{0}y",
        &"a".repeat(129),
    ] {
        assert_eq!(
            sealed_reason(&with(&|v| v["keystore"] = bad.into())),
            "the key file's name is not a plain file name",
            "{bad:?}"
        );
    }
    for good in ["node.key", "node-1_a.key", &"a".repeat(128)] {
        assert!(
            parse_stored(
                with(&|v| v["keystore"] = good.into()).as_bytes(),
                path,
                None
            )
            .is_ok()
        );
    }
    assert_eq!(
        sealed_reason(&with(&|v| v["keyId"] = "00".into())),
        "a member is not 64 digits"
    );
    assert_eq!(
        sealed_reason(&with(&|v| v["format"] = "x".into())),
        "its format is not a node key file's"
    );
}

#[test]
fn a_plaintext_seed_is_refused_where_the_policy_says_so_and_a_sealed_file_never_is() {
    let path = Path::new("node-key.json");
    let refused = parse_stored(text(0xab).as_bytes(), path, Some("testnet"));
    match refused {
        Err(NodeKeyError::Plaintext { network, .. }) => assert_eq!(network, "testnet"),
        other => panic!("{other:?}"),
    }
    let message = parse_stored(text(0xab).as_bytes(), path, Some("testnet"))
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("key encrypt") && message.contains("testnet"),
        "{message}"
    );
    // The refusal does not wait for the seed to be well formed.
    let bad = serde_json::json!({"format": FORMAT, "seed": "zz", "keyId": "00"}).to_string();
    assert!(matches!(
        parse_stored(bad.as_bytes(), path, Some("mainnet")),
        Err(NodeKeyError::Plaintext { .. })
    ));
    assert!(parse_stored(text(0xab).as_bytes(), path, None).is_ok());
    assert!(parse_stored(sealed_text("n.key", 0xab).as_bytes(), path, Some("testnet")).is_ok());
}

#[test]
fn the_key_of_an_opened_seed_is_the_key_the_file_names_and_no_other() {
    let path = Path::new("node-key.json");
    let (id, _) = made(0xab);
    let plain = parsed(&text(0xab)).unwrap();
    let key = NodeKey::from_seed(&[0xab; 32], id, path).unwrap();
    assert_eq!(key.key_id(), plain.key_id());
    assert_eq!(key.public(), plain.public());
    assert!(matches!(
        NodeKey::from_seed(&[0xcd; 32], id, path),
        Err(NodeKeyError::Malformed { .. })
    ));
}

#[test]
fn the_permission_check_covers_the_sealed_form_and_the_plaintext_policy_comes_after_it() {
    let config = Config::new("sealed-modes");
    config.write(&sealed_text("node.key", 0xab), 0o600);
    assert!(matches!(
        load_stored(&config.0, None),
        Ok(Stored::Sealed(_))
    ));
    assert!(matches!(
        load_stored(&config.0, Some("mainnet")),
        Ok(Stored::Sealed(_))
    ));
    assert!(matches!(load(&config.0), Err(NodeKeyError::Sealed(_))));
    config.write(&sealed_text("node.key", 0xab), 0o640);
    assert!(matches!(
        load_stored(&config.0, None),
        Err(NodeKeyError::Unsafe(_))
    ));
    // A plaintext file others can reach is unsafe before it is plaintext.
    config.write(&text(0xab), 0o644);
    assert!(matches!(
        load_stored(&config.0, Some("mainnet")),
        Err(NodeKeyError::Unsafe(_))
    ));
    config.write(&text(0xab), 0o600);
    assert!(matches!(
        load_stored(&config.0, Some("mainnet")),
        Err(NodeKeyError::Plaintext { .. })
    ));
    assert!(matches!(load_stored(&config.0, None), Ok(Stored::Plain(_))));
}

#[test]
fn a_generated_key_is_written_private_and_reads_back_as_the_same_key() {
    let config = Config::new("generate");
    let key = generate(&config.0).unwrap();
    let file = path(&config.0);
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let loaded = load(&config.0).unwrap();
    assert_eq!(loaded.key_id(), key.key_id());
    assert_eq!(loaded.public(), key.public());
    assert_eq!(loaded.node_id(), key.node_id());
    assert_eq!(key.node_id(), NodeId::of(key.public()));
    // The file is the one document of the format and ends in a line feed.
    let written = fs::read_to_string(&file).unwrap();
    assert!(written.ends_with("}\n"));
    let value: serde_json::Value = serde_json::from_str(&written).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["format", "seed", "keyId"]);
}

#[test]
fn two_generated_keys_differ() {
    let (a, b) = (Config::new("generate-a"), Config::new("generate-b"));
    let (first, second) = (generate(&a.0).unwrap(), generate(&b.0).unwrap());
    assert_ne!(first.key_id(), second.key_id());
    assert_ne!(first.node_id(), second.node_id());
}

#[test]
fn a_key_is_never_written_over_a_file_or_a_link_that_is_there() {
    let config = Config::new("generate-exists");
    let first = generate(&config.0).unwrap();
    let before = fs::read(path(&config.0)).unwrap();
    assert!(matches!(
        generate(&config.0),
        Err(NodeKeyError::Exists(file)) if file == path(&config.0)
    ));
    assert!(matches!(
        write_seed(&config.0, &[7; 32]),
        Err(NodeKeyError::Exists(_))
    ));
    assert_eq!(fs::read(path(&config.0)).unwrap(), before);
    assert_eq!(load(&config.0).unwrap().key_id(), first.key_id());
    // A link in the file's place (to a file that does not exist) is not followed.
    let other = Config::new("generate-link");
    symlink(other.0.join("elsewhere"), path(&other.0)).unwrap();
    assert!(matches!(generate(&other.0), Err(NodeKeyError::Exists(_))));
    assert!(!other.0.join("elsewhere").exists());
}

#[test]
fn a_key_is_not_written_into_a_directory_that_does_not_exist() {
    let config = Config::new("generate-missing");
    let missing = config.0.join("no-such-directory");
    assert!(matches!(
        generate(&missing),
        Err(NodeKeyError::NotWritten(_))
    ));
}

#[test]
fn a_written_seed_gives_the_key_of_that_seed() {
    let config = Config::new("write-seed");
    let key = write_seed(&config.0, &[0x5a; 32]).unwrap();
    let (id, digits) = made(0x5a);
    assert_eq!(key.key_id(), id);
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path(&config.0)).unwrap()).unwrap();
    assert_eq!(value["seed"], digits);
    assert_eq!(value["keyId"], hex::encode(&id.0));
    assert_eq!(load(&config.0).unwrap().node_id(), key.node_id());
}
