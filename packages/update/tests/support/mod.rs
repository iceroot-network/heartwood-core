//! Test support: temporary directories, a release key made in the test, tar archives and fake
//! release directories. No test touches the network.

#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use heartwood_primitives::mldsa::{self, AnyPublicKey, MlDsaSeed};
use heartwood_update::channel::{channel_name, signature_name};
use heartwood_update::sums::{SUMS_NAME, SUMS_SIGNATURE_NAME, archive_name};
use heartwood_update::{ReleaseTag, TrustedKeys};

/// A directory removed when dropped.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "hw-update-it-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = chmod_tree(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Make every directory under `path` writable again, so it can be removed.
fn chmod_tree(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if fs::symlink_metadata(path)?.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? {
            chmod_tree(&entry?.path())?;
        }
    }
    Ok(())
}

/// A release key made for one test.
pub struct TestKey {
    seed: MlDsaSeed,
    pub public: AnyPublicKey,
}

impl TestKey {
    pub fn new() -> TestKey {
        let seed = MlDsaSeed::generate().unwrap();
        let public = seed.public_key();
        TestKey { seed, public }
    }

    /// The raw signature of `message`, as `openssl pkeyutl -sign -rawin` writes it.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        mldsa::sign_hedged(&self.seed, message)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    /// Trust this key alone, in a slot named `test`.
    pub fn trusted(&self) -> TrustedKeys {
        TrustedKeys::from_keys(vec![("test".to_owned(), self.public.clone())])
    }
}

pub fn tag(text: &str) -> ReleaseTag {
    ReleaseTag::parse(text).unwrap()
}

/// One tar member: name, type flag and contents.
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: u8,
    pub data: &'a [u8],
}

pub fn file<'a>(name: &'a str, data: &'a [u8]) -> Entry<'a> {
    Entry {
        name,
        kind: b'0',
        data,
    }
}

/// A ustar header for `entry` (GNU tar's magic when `gnu`).
fn header(entry: &Entry<'_>, gnu: bool) -> [u8; 512] {
    let mut block = [0_u8; 512];
    let mut put = |at: usize, bytes: &[u8]| block[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, entry.name.as_bytes());
    put(100, b"0000755\0");
    put(108, b"0001750\0");
    put(116, b"0001750\0");
    put(124, format!("{:011o}\0", entry.data.len()).as_bytes());
    put(136, b"15305442500\0");
    put(148, b"        ");
    put(156, &[entry.kind]);
    put(257, if gnu { b"ustar  \0" } else { b"ustar\x0000" });
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// The raw tar of `entries`.
pub fn tar(entries: &[Entry<'_>], gnu: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend_from_slice(&header(entry, gnu));
        out.extend_from_slice(entry.data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

pub const BINARY: &[u8] = b"#!/bin/sh\necho new heartwood\n";

/// The archive of a release with the four files.
pub fn release_archive(binary: &[u8]) -> Vec<u8> {
    gzip(&tar(
        &[
            file("heartwood", binary),
            file("LICENSE", b"license text\n"),
            file("NOTICE", b"notice text\n"),
            file(
                "BUILD-INFO.txt",
                b"release: v0.1.0-testnet.3\nfeatures: none\n",
            ),
        ],
        true,
    ))
}

/// Write a release of `tag` into `dir` with `archive` as its archive, signed by `key`.
pub fn write_release(dir: &Path, tag: &ReleaseTag, archive: &[u8], key: &TestKey) {
    let name = archive_name(tag);
    fs::write(dir.join(&name), archive).unwrap();
    let digest = heartwood_update::hex(&heartwood_primitives::hash::sha256(archive));
    let sums = format!(
        "{digest}  {name}\n{}  join-bundle.tar.gz\n",
        "ab".repeat(32)
    );
    fs::write(dir.join(SUMS_NAME), &sums).unwrap();
    fs::write(dir.join(SUMS_SIGNATURE_NAME), key.sign(sums.as_bytes())).unwrap();
}

/// The text of a channel file.
pub fn channel_text(
    network: &str,
    newest: &str,
    lowest: &str,
    issued: &str,
    expires: &str,
) -> String {
    format!(
        r#"{{"format": 1, "network": "{network}", "newest": "{newest}", "lowest_supported": "{lowest}", "issued": "{issued}", "expires": "{expires}"}}"#
    )
}

/// Write the channel file `text` of `network` into `dir`, signed by `key`.
pub fn write_channel(dir: &Path, network: &str, text: &str, key: &TestKey) {
    let name = channel_name(network);
    fs::write(dir.join(&name), text).unwrap();
    fs::write(dir.join(signature_name(&name)), key.sign(text.as_bytes())).unwrap();
}

/// 2026-12-11T18:00:00Z, the "now" of the tests.
pub const NOW: u64 = 1_797_012_000;
