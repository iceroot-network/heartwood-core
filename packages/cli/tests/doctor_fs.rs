//! The doctor's files: `Readable` refuses every key-file name in any letter case and every path
//! outside the readable roots; `HostFs` opens without following a final link and refuses, unread,
//! a descriptor with a key file's device and inode (a hard link, a link swapped in after the name
//! check, a key file that is itself a link); metadata, listings and `statvfs`; the signing
//! record's parser. That `KeyFile` yields no bytes is a compile-fail doc test on the type.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use heartwood_cli::doctor::seams::{
    DoctorFs, FileKind, FsError, KEY_FILE_NAMES, KeyFile, ProcFile, ProcView, Readable,
    ReadableRoots, RefusedPath,
};
use heartwood_cli::doctor::sources::ParseError;
use heartwood_cli::doctor::sources::fs::{
    HostFs, MAX_SIGNING_RECORD_FILES, READABLE_FILES, SIGNING_RECORD_KEY_FORMAT,
    SIGNING_RECORD_MARKER_FORMAT, SignedEntry, parse_signing_record, parse_signing_record_files,
    parse_signing_record_key,
};
use heartwood_kernel::config::names::OLD_RECORD_KEYS;
use heartwood_kernel::paths::Paths;

/// What the planted key file holds; no read may ever return it.
const SECRET: &[u8] = b"{\"secrets\":[\"canary words that must never be read\"]}";

/// A node's five directories under a fresh root, with a key file in its configuration directory.
struct Node {
    root: PathBuf,
    paths: Paths,
}

impl Node {
    fn new(test: &str) -> Node {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("doctor-fs")
            .join(test);
        if root.exists() {
            let _ = fs::set_permissions(root.join("config"), fs::Permissions::from_mode(0o700));
            fs::remove_dir_all(&root).unwrap();
        }
        let dir = |name: &str| root.join(name);
        let paths = Paths {
            config: dir("config"),
            data: dir("data"),
            cache: dir("cache"),
            log: dir("log"),
            temp: dir("temp"),
        };
        for dir in [
            &paths.config,
            &paths.data,
            &paths.cache,
            &paths.log,
            &paths.temp,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        let node = Node { root, paths };
        fs::write(node.key(), SECRET).unwrap();
        fs::set_permissions(node.key(), fs::Permissions::from_mode(0o600)).unwrap();
        node
    }

    fn key(&self) -> PathBuf {
        self.paths.config.join("validators.json")
    }

    fn roots(&self) -> ReadableRoots {
        ReadableRoots::for_paths(&self.paths)
    }

    fn fs(&self) -> HostFs {
        HostFs::new(vec![KeyFile::new(self.key())])
    }

    fn readable(&self, path: &Path) -> Readable {
        Readable::new(path, &self.roots()).unwrap()
    }
}

#[test]
fn every_key_file_name_is_refused_in_any_letter_case_and_directory() {
    let node = Node::new("names");
    let roots = node.roots();
    let spellings = [
        "validators.json",
        "VALIDATORS.JSON",
        "Validators.json",
        "vAlIdAtOrS.JsOn",
    ];
    let dirs = [
        &node.paths.config,
        &node.paths.data,
        &node.paths.cache,
        &node.paths.log,
        &node.paths.temp,
    ];
    for name in KEY_FILE_NAMES.iter().copied().chain(spellings) {
        for dir in dirs
            .iter()
            .map(|dir| dir.as_path())
            .chain([Path::new("/proc")])
        {
            let path = dir.join(name);
            assert_eq!(
                Readable::new(&path, &roots),
                Err(RefusedPath::KeyFileName),
                "{path:?}"
            );
        }
    }
    let near = [
        "validators.json.bak",
        "validators.jsonx",
        "old-validators.json",
    ];
    for name in near {
        assert!(
            Readable::new(&node.paths.config.join(name), &roots).is_ok(),
            "{name}"
        );
    }
}

#[test]
fn paths_outside_the_readable_roots_are_refused() {
    let node = Node::new("roots");
    let roots = node.roots();
    let config2 = format!("{}2/app.json", node.paths.config.display());
    let parent = node.root.join("notes.txt");
    let outside = [
        "/etc/passwd",
        "/etc/ufw/ufw.conf.bak",
        "/etc/ufw",
        "/run/systemd/timesync",
        "/run/systemd/timesync/synchronized.old",
        "/procfs/net/tcp",
        "/system/x",
        // The fixed files of /proc and /sys are read through ProcFile alone.
        "/proc/self/status",
        "/proc/4242/environ",
        "/sys/dev/block/259:0/queue/rotational",
        config2.as_str(),
        parent.to_str().unwrap(),
    ];
    for path in outside {
        assert_eq!(
            Readable::new(Path::new(path), &roots),
            Err(RefusedPath::OutsideRoots),
            "{path}"
        );
    }
    let dotted = node.paths.log.join("../config/app.json");
    assert_eq!(
        Readable::new(&dotted, &roots),
        Err(RefusedPath::DotComponent)
    );
    let current = node.paths.log.join("./x.log");
    assert!(
        Readable::new(&current, &roots).is_ok(),
        "a . inside a path is dropped by Path"
    );
    assert_eq!(
        Readable::new(Path::new("log/x.log"), &roots),
        Err(RefusedPath::NotAbsolute)
    );
    for file in READABLE_FILES {
        assert!(Readable::new(Path::new(file), &roots).is_ok(), "{file}");
    }
    let refused = FsError::Refused(RefusedPath::OutsideRoots);
    assert_eq!(
        refused.to_string(),
        "refused: the path is outside the instance's directories"
    );
}

#[test]
fn a_plain_file_is_read_whole_or_by_its_tail() {
    let node = Node::new("plain");
    let fs_ = node.fs();
    let file = node.paths.data.join("record.json");
    fs::write(&file, b"0123456789").unwrap();
    let readable = node.readable(&file);
    assert_eq!(fs_.read(&readable, 10).unwrap(), b"0123456789");
    assert_eq!(fs_.read(&readable, 9), Err(FsError::TooLarge { max: 9 }));
    let tail = fs_.tail(&readable, 4).unwrap();
    assert_eq!(
        (tail.bytes.as_slice(), tail.start, tail.len),
        (&b"6789"[..], 6, 10)
    );
    let whole = fs_.tail(&readable, 100).unwrap();
    assert_eq!(
        (whole.bytes.as_slice(), whole.start, whole.len),
        (&b"0123456789"[..], 0, 10)
    );
    let empty = fs_.tail(&readable, 0).unwrap();
    assert_eq!((empty.bytes.len(), empty.start, empty.len), (0, 10, 10));
    let missing = node.readable(&node.paths.data.join("missing.json"));
    assert_eq!(
        fs_.read(&missing, 10),
        Err(FsError::Io(ErrorKind::NotFound))
    );
    let status = heartwood_cli::doctor::sources::procfs::HostProc.read(ProcFile::SelfStatus);
    assert!(
        status.unwrap().starts_with(b"Name:"),
        "a /proc file reads to its end although its size is 0"
    );
}

#[test]
fn an_innocently_named_symbolic_link_to_a_key_file_is_not_followed() {
    let node = Node::new("symlink");
    let fs_ = node.fs();
    let link = node.paths.log.join("solar-testnet-relay-current.log");
    symlink(node.key(), &link).unwrap();
    let readable = node.readable(&link);
    for result in [
        fs_.read(&readable, 1 << 20).map(drop),
        fs_.tail(&readable, 1 << 20).map(drop),
    ] {
        let error = result.unwrap_err();
        assert!(
            matches!(error, FsError::Io(kind) if kind != ErrorKind::NotFound),
            "{error:?}"
        );
    }
    let relative = node.paths.data.join("notes.json");
    symlink("../config/validators.json", &relative).unwrap();
    assert!(fs_.read(&node.readable(&relative), 1 << 20).is_err());
}

#[test]
fn a_hard_link_to_a_key_file_is_refused_by_device_and_inode() {
    let node = Node::new("hardlink");
    let fs_ = node.fs();
    let link = node.paths.log.join("solar-testnet-forger-current.log");
    fs::hard_link(node.key(), &link).unwrap();
    let readable = node.readable(&link);
    assert_eq!(fs_.read(&readable, 1 << 20), Err(FsError::KeyFile));
    assert_eq!(fs_.tail(&readable, 1 << 20), Err(FsError::KeyFile));
    assert_eq!(FsError::KeyFile.to_string(), "the file is a key file");
}

#[test]
fn a_link_swapped_in_after_the_name_check_is_refused_on_the_open_descriptor() {
    let node = Node::new("swap");
    let fs_ = node.fs();
    let file = node.paths.data.join("forger/signing-record.json");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, b"{}").unwrap();
    let readable = node.readable(&file);
    assert_eq!(fs_.read(&readable, 1024).unwrap(), b"{}");

    let staged = node.paths.data.join("forger/staged");
    fs::hard_link(node.key(), &staged).unwrap();
    fs::rename(&staged, &file).unwrap();
    assert_eq!(fs_.read(&readable, 1 << 20), Err(FsError::KeyFile));
    assert_eq!(fs_.tail(&readable, 1 << 20), Err(FsError::KeyFile));

    symlink(node.key(), &staged).unwrap();
    fs::rename(&staged, &file).unwrap();
    assert!(matches!(fs_.read(&readable, 1 << 20), Err(FsError::Io(_))));
}

#[test]
fn a_key_file_that_is_itself_a_link_protects_its_target() {
    let node = Node::new("keylink");
    let target = node.paths.data.join("keys-store.json");
    fs::rename(node.key(), &target).unwrap();
    symlink(&target, node.key()).unwrap();
    let fs_ = node.fs();
    assert_eq!(
        fs_.read(&node.readable(&target), 1 << 20),
        Err(FsError::KeyFile)
    );
    let facts = KeyFile::new(node.key()).facts(&fs_).unwrap();
    assert_eq!(facts.own.kind, FileKind::Symlink);
    assert_eq!(facts.target.map(|meta| meta.kind), Some(FileKind::File));
    assert_eq!(facts.link_target, Some(target));
}

#[test]
fn a_key_file_whose_identity_cannot_be_read_refuses_every_open() {
    let node = Node::new("unreadable");
    let file = node.paths.data.join("plain.json");
    fs::write(&file, b"{}").unwrap();
    let absent = HostFs::new(vec![KeyFile::new(
        node.paths.config.join("VALIDATORS.json"),
    )]);
    assert_eq!(absent.read(&node.readable(&file), 16).unwrap(), b"{}");
    if fs::metadata(&file).unwrap().uid() == 0 {
        return;
    }
    fs::set_permissions(&node.paths.config, fs::Permissions::from_mode(0o000)).unwrap();
    let read = node.fs().read(&node.readable(&file), 16);
    fs::set_permissions(&node.paths.config, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(read, Err(FsError::Io(ErrorKind::PermissionDenied)));
}

#[test]
fn pipes_and_directories_are_not_read() {
    let node = Node::new("special");
    let fs_ = node.fs();
    let pipe = node.paths.log.join("solar-testnet-relay-current.log");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    let invalid = Err(FsError::Io(ErrorKind::InvalidInput));
    assert_eq!(fs_.read(&node.readable(&pipe), 16).map(drop), invalid);
    assert_eq!(
        fs_.read(&node.readable(&node.paths.log), 16).map(drop),
        invalid
    );
}

#[test]
fn metadata_listings_and_space_come_without_opening_a_key_file() {
    let node = Node::new("meta");
    let fs_ = node.fs();
    let facts = KeyFile::new(node.key()).facts(&fs_).unwrap();
    assert_eq!((facts.own.kind, facts.own.mode), (FileKind::File, 0o600));
    assert_eq!(facts.own.size, u64::try_from(SECRET.len()).unwrap());
    assert!(facts.own.nlink == 1 && facts.target.is_none() && facts.link_target.is_none());
    assert!(facts.own.modified_ms > 1_700_000_000_000);
    let dangling = node.paths.config.join("peers.json");
    symlink("gone.json", &dangling).unwrap();
    let facts = fs_.facts(&dangling).unwrap();
    assert_eq!((facts.own.kind, facts.target), (FileKind::Symlink, None));
    assert_eq!(facts.link_target, Some(PathBuf::from("gone.json")));
    let missing = fs_.facts(&node.paths.config.join("app.json")).unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::NotFound);
    let run = node.paths.data.join("run");
    assert_eq!(fs_.facts(&run).unwrap_err().kind(), ErrorKind::NotFound);

    fs::write(node.paths.config.join("app.json"), b"{}").unwrap();
    let names = fs_.list(&node.readable(&node.paths.config)).unwrap();
    assert_eq!(names, ["app.json", "peers.json", "validators.json"]);
    let linked = node.paths.temp.join("config-link");
    symlink(&node.paths.config, &linked).unwrap();
    let not_dir = Err(FsError::Io(ErrorKind::NotADirectory));
    assert_eq!(fs_.list(&node.readable(&linked)), not_dir);
    assert_eq!(
        fs_.list(&node.readable(&node.paths.config.join("app.json"))),
        not_dir
    );

    let stats = fs_.stats(&node.paths.data).unwrap();
    assert!(stats.total_bytes > 0 && stats.available_bytes <= stats.total_bytes);
    assert!(stats.available_inodes <= stats.total_inodes);
    let gone = fs_.stats(&node.paths.data.join("missing"));
    assert_eq!(gone, Err(FsError::Io(ErrorKind::NotFound)));
}

const GENESIS: &str = "7b9a7c6a462a0f2b0b1c7d3bd8a3e3b8e2d5b8c5a1f5d9e0c7b6a5f4e3d2c1b0";
const CHAIN_ID: u64 = 27_668;
const KEY_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const KEY_B: &str = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
const BLOCK: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

/// The marker, `signing-record-by-key.json`, of the chain with `genesis`.
fn marker(genesis: &str) -> String {
    format!(
        r#"{{"format":"{SIGNING_RECORD_MARKER_FORMAT}","keys":"signing-record-by-key","chainId":{CHAIN_ID},"genesisHash":"{genesis}"}}"#
    )
}

/// A key's file, with its name.
fn key_file(key: &str, height: u32, slot: i64, block: &str) -> (String, Vec<u8>) {
    let text = format!(
        r#"{{"format":"{SIGNING_RECORD_KEY_FORMAT}","key":"{key}","height":{height},"slot":{slot},"id":"{block}","bytes":"00ff","chainId":{CHAIN_ID},"genesisHash":"{GENESIS}"}}"#
    );
    (format!("{key}.json"), text.into_bytes())
}

/// The text of a key file of `key` with the entry's fields as given.
fn entry_file(key: &str, height: &str, slot: &str) -> (String, Vec<u8>) {
    let text = format!(
        r#"{{"format":"{SIGNING_RECORD_KEY_FORMAT}","key":"{key}","height":{height},"slot":{slot},"id":"{BLOCK}","bytes":"00ff00ff","chainId":{CHAIN_ID},"genesisHash":"{GENESIS}"}}"#
    );
    (format!("{key}.json"), text.into_bytes())
}

fn signed(key: &str, height: u32, slot: i64, block: &str) -> SignedEntry {
    SignedEntry {
        key_id: key.into(),
        height,
        slot,
        block_id: block.into(),
    }
}

#[test]
fn the_signing_record_keeps_public_chain_data_and_drops_the_blocks_bytes() {
    let ours = marker(GENESIS);
    let files = [entry_file(KEY_B, "12", "34"), entry_file(KEY_A, "11", "-2")];
    let facts = parse_signing_record_files(Some(ours.as_bytes()), &files)
        .unwrap()
        .unwrap();
    assert!(facts.known_format);
    assert_eq!(
        (facts.genesis_hash.as_str(), facts.chain_id),
        (GENESIS, Some(CHAIN_ID))
    );
    let keys: Vec<&str> = facts.entries.iter().map(|e| e.key_id.as_str()).collect();
    assert_eq!(keys, [KEY_A, KEY_B]);
    let b = &facts.entries[1];
    assert_eq!((b.height, b.slot, b.block_id.as_str()), (12, 34, BLOCK));
    assert_eq!(facts.entries[0].slot, -2);
    assert!(!format!("{facts:?}").contains("00ff00ff"));

    // Capitals in the block id are read as lowercase.
    let (name, bytes) = entry_file(KEY_A, "1", "1");
    let upper = String::from_utf8(bytes)
        .unwrap()
        .replace(BLOCK, &BLOCK.to_ascii_uppercase());
    let facts = parse_signing_record_key(&name, upper.as_bytes()).unwrap();
    assert_eq!(facts.entries[0].block_id, BLOCK);
    // A marker alone is a record with no entries.
    let empty = parse_signing_record(ours.as_bytes()).unwrap();
    assert!(empty.known_format && empty.entries.is_empty());
}

#[test]
fn a_signing_record_of_another_format_or_chain_is_marked_not_guessed() {
    let other = marker(GENESIS).replace("by-key/1", "by-key/2");
    let facts = parse_signing_record(other.as_bytes()).unwrap();
    assert!(!facts.known_format && facts.genesis_hash.is_empty() && facts.entries.is_empty());
    assert_eq!(facts.chain_id, None);
    // A genesis hash that is not 64 lowercase hex digits names no chain.
    for odd in ["not a hash", &GENESIS.to_ascii_uppercase()] {
        let text = marker(GENESIS).replace(GENESIS, odd);
        let facts = parse_signing_record(text.as_bytes()).unwrap();
        assert!(facts.known_format && facts.genesis_hash.is_empty(), "{odd}");
    }
}

#[test]
fn a_signing_record_entry_the_forger_would_refuse_makes_the_file_malformed() {
    let bad = Err(ParseError::Malformed("signing record"));
    let refused = [
        entry_file(KEY_A, "4294967296", "1"),
        entry_file(KEY_A, "-1", "1"),
        entry_file(KEY_A, "1", "1.5"),
    ];
    for (name, bytes) in refused {
        assert_eq!(parse_signing_record_key(&name, &bytes), bad, "{name}");
    }
    let (name, bytes) = entry_file(KEY_A, "1", "1");
    let text = String::from_utf8(bytes).unwrap();
    for changed in [
        text.replace(BLOCK, "ab"),
        text.replace(r#","bytes":"00ff00ff""#, ""),
        text.replace("00ff00ff", "zz"),
        text.replace("00ff00ff", "00f"),
    ] {
        assert_eq!(parse_signing_record_key(&name, changed.as_bytes()), bad);
    }
    // Hex in either case and no bytes at all decode, as the forger decodes them.
    for bytes in ["00FF00ff", ""] {
        let changed = text.replace("00ff00ff", bytes);
        assert!(
            parse_signing_record_key(&name, changed.as_bytes()).is_ok(),
            "{bytes}"
        );
    }
}

#[test]
fn the_signing_record_reads_the_marker_and_the_key_files() {
    let ours = marker(GENESIS);
    let other = "ab".repeat(32);
    let (a, b) = (signed(KEY_A, 11, 20, BLOCK), signed(KEY_B, 12, 21, BLOCK));
    // Neither: no record.
    assert_eq!(parse_signing_record_files(None, &[]), Ok(None));
    // The marker and the key files (a torn temporary file is left out, as the forger leaves it).
    let mut files = vec![
        key_file(KEY_B, 12, 21, BLOCK),
        key_file(KEY_A, 11, 20, BLOCK),
    ];
    files.push(("torn.json.tmp".into(), key_file(KEY_B, 1, 1, BLOCK).1));
    let facts = parse_signing_record_files(Some(ours.as_bytes()), &files)
        .unwrap()
        .unwrap();
    assert!(facts.known_format && facts.genesis_hash == GENESIS);
    assert_eq!(facts.entries, [a.clone(), b]);
    // A start stopped before its marker was written: the key files alone.
    let keys_only = parse_signing_record_files(None, &files).unwrap().unwrap();
    assert_eq!(keys_only.entries, facts.entries);
    let one = parse_signing_record_files(None, &[key_file(KEY_A, 11, 20, BLOCK)]);
    assert_eq!(one.unwrap().unwrap().entries, [a]);
    // Files of different chains match no chain.
    let elsewhere = parse_signing_record_files(Some(marker(&other).as_bytes()), &files);
    let elsewhere = elsewhere.unwrap().unwrap();
    assert_eq!(
        (elsewhere.genesis_hash.as_str(), elsewhere.chain_id),
        ("", Some(CHAIN_ID))
    );
    // A marker of an unknown format is not guessed.
    let unknown = ours.replace(
        SIGNING_RECORD_MARKER_FORMAT,
        "heartwood-signing-record-by-key/2",
    );
    let unknown = parse_signing_record_files(Some(unknown.as_bytes()), &files)
        .unwrap()
        .unwrap();
    assert!(!unknown.known_format);
}

#[test]
fn a_signing_record_the_forger_would_not_start_on_is_malformed() {
    let bad = Err(ParseError::Malformed("signing record"));
    // A key file under another key's name, a key file whose entry the forger would refuse.
    let (_, bytes) = key_file(KEY_A, 11, 20, BLOCK);
    let renamed = [(format!("{KEY_B}.json"), bytes.clone())];
    assert_eq!(parse_signing_record_files(None, &renamed), bad);
    let text = String::from_utf8(bytes)
        .unwrap()
        .replace(r#","bytes":"00ff""#, "");
    let no_bytes = [(format!("{KEY_A}.json"), text.into_bytes())];
    assert_eq!(parse_signing_record_files(None, &no_bytes), bad);
    // Bytes that are not even-length hex, which the forger cannot decode.
    for bytes in ["zz", "00f"] {
        let text = String::from_utf8(key_file(KEY_A, 11, 20, BLOCK).1).unwrap();
        let file = [(
            format!("{KEY_A}.json"),
            text.replace("00ff", bytes).into_bytes(),
        )];
        assert_eq!(parse_signing_record_files(None, &file), bad, "{bytes}");
    }
    // A key file that carries a key of the earlier layout, or any key the forger does not know,
    // which stops the forger's start; a validator key is the forger's own.
    let (_, ours) = key_file(KEY_A, 11, 20, BLOCK);
    let ours = String::from_utf8(ours).unwrap();
    let with = |key: &str| ours.replace(r#""key":"#, &format!(r#""{key}":"x","key":"#));
    let mut cases = vec![(with("note"), false), (with("validator"), true)];
    cases.extend(OLD_RECORD_KEYS.iter().map(|(old, _)| (with(old), false)));
    for (text, accepted) in cases {
        let file = [(format!("{KEY_A}.json"), text.into_bytes())];
        assert_eq!(parse_signing_record_files(None, &file).is_ok(), accepted);
    }
    for (old, _) in OLD_RECORD_KEYS {
        let text = marker(GENESIS).replace(r#""keys":"#, &format!(r#""{old}":"x","keys":"#));
        assert_eq!(parse_signing_record_files(Some(text.as_bytes()), &[]), bad);
    }
    // A key file at the marker's path, which the forger reads as no signing record.
    let (_, key_text) = key_file(KEY_A, 11, 20, BLOCK);
    assert_eq!(parse_signing_record_files(Some(&key_text), &[]), bad);
    // A file named `.tmp` has no stem: it is no temporary file, and the forger refuses it.
    let dot = [
        key_file(KEY_A, 11, 20, BLOCK),
        (".tmp".into(), key_file(KEY_B, 1, 1, BLOCK).1),
    ];
    assert_eq!(parse_signing_record_files(None, &dot), bad);
}

/// `count` key files of keys of their own, all of slot 20.
fn key_files(count: usize) -> Vec<(String, Vec<u8>)> {
    (0..count)
        .map(|n| key_file(&format!("{n:064x}"), 11, 20, BLOCK))
        .collect()
}

#[test]
fn the_signing_record_holds_as_many_key_files_as_the_forger_reads_temporary_files_counted() {
    let marker = marker(GENESIS);
    // Exactly as many as the forger reads: read; one more is refused.
    let edge = key_files(MAX_SIGNING_RECORD_FILES);
    let read = parse_signing_record_files(Some(marker.as_bytes()), &edge).unwrap();
    assert_eq!(read.unwrap().entries.len(), MAX_SIGNING_RECORD_FILES);
    let bad = Err(ParseError::Malformed("signing record"));
    let over = key_files(MAX_SIGNING_RECORD_FILES + 1);
    assert_eq!(
        parse_signing_record_files(Some(marker.as_bytes()), &over),
        bad
    );
    // The forger counts a temporary file before it removes it: one beside the most key files it
    // reads is one too many, beside one fewer it is left out.
    let mut torn = edge.clone();
    torn.push(("torn.json.tmp".into(), key_file(KEY_B, 1, 1, BLOCK).1));
    assert_eq!(
        parse_signing_record_files(Some(marker.as_bytes()), &torn),
        bad
    );
    let mut fewer = key_files(MAX_SIGNING_RECORD_FILES - 1);
    fewer.push(("torn.json.tmp".into(), key_file(KEY_B, 1, 1, BLOCK).1));
    let read = parse_signing_record_files(Some(marker.as_bytes()), &fewer).unwrap();
    assert_eq!(read.unwrap().entries.len(), MAX_SIGNING_RECORD_FILES - 1);
}
