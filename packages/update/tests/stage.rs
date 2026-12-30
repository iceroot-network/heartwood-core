//! Staging a release from a local directory: the signature and hash checks, the archive reader, the
//! `.part` files and the clean-up after a failure; and the facts a staged binary reports.

mod support;

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use heartwood_update::UpdateError;
use heartwood_update::archive::{self, MEMBERS};
use heartwood_update::facts::{StagedFacts, check_staged};
use heartwood_update::staging::{
    DirSource, Source, Staging, read_small, stage_release, update_dir,
};
use heartwood_update::sums::{SUMS_SIGNATURE_NAME, archive_name};
use support::{
    BINARY, Entry, TempDir, TestKey, file, gzip, release_archive, tag, tar, write_release,
};

const TAG: &str = "v0.1.0-testnet.3";

struct Release {
    source: TempDir,
    root: TempDir,
    key: TestKey,
}

fn release(archive: &[u8]) -> Release {
    let source = TempDir::new("source");
    let key = TestKey::new();
    write_release(source.path(), &tag(TAG), archive, &key);
    Release {
        source,
        root: TempDir::new("root"),
        key,
    }
}

impl Release {
    fn stage(&self) -> Result<heartwood_update::staging::StagedRelease, UpdateError> {
        let mut source = DirSource(self.source.path().to_path_buf());
        stage_release(
            self.root.path(),
            &tag(TAG),
            &mut source,
            &self.key.trusted(),
        )
    }

    fn tag_dir(&self) -> PathBuf {
        update_dir(self.root.path()).join(TAG)
    }
}

#[test]
fn a_signed_release_is_staged_and_unpacked() {
    let release = release(&release_archive(BINARY));
    let staged = release.stage().unwrap();
    assert_eq!(staged.signed_by, "test");
    assert_eq!(
        staged.files.binary,
        release.tag_dir().join("release/heartwood")
    );
    assert_eq!(fs::read(&staged.files.binary).unwrap(), BINARY);
    assert_eq!(
        fs::metadata(&staged.files.binary)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    for member in MEMBERS {
        assert!(staged.files.dir.join(member).is_file(), "{member}");
    }
    assert_eq!(
        fs::metadata(release.tag_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    // No `.part` file is left; the archive is kept under its name.
    let names: Vec<String> = fs::read_dir(release.tag_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|name| !name.ends_with(".part")),
        "{names:?}"
    );
    assert!(names.contains(&archive_name(&tag(TAG))));
    staged.staging.remove().unwrap();
    assert!(!release.tag_dir().exists());
}

#[test]
fn a_corrupted_download_is_refused_and_the_tag_directory_removed() {
    let release = release(&release_archive(BINARY));
    let path = release.source.join(&archive_name(&tag(TAG)));
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        release.stage().unwrap_err(),
        UpdateError::HashMismatch(archive_name(&tag(TAG)))
    );
    assert!(!release.tag_dir().exists());
}

#[test]
fn a_release_signed_by_another_key_is_refused() {
    let release = release(&release_archive(BINARY));
    let sums = fs::read(release.source.join("SHA256SUMS")).unwrap();
    fs::write(
        release.source.join(SUMS_SIGNATURE_NAME),
        TestKey::new().sign(&sums),
    )
    .unwrap();
    assert_eq!(
        release.stage().unwrap_err(),
        UpdateError::BadSignature("SHA256SUMS".to_owned())
    );
    assert!(!release.tag_dir().exists());
}

#[test]
fn a_release_of_another_tag_is_refused() {
    let release = release(&release_archive(BINARY));
    let mut source = DirSource(release.source.path().to_path_buf());
    let other = tag("v0.1.0-testnet.4");
    let error = stage_release(
        release.root.path(),
        &other,
        &mut source,
        &release.key.trusted(),
    )
    .unwrap_err();
    assert!(matches!(error, UpdateError::Sums(m) if m.contains("testnet.4")));
}

#[test]
fn a_missing_file_is_refused() {
    let release = release(&release_archive(BINARY));
    fs::remove_file(release.source.join(SUMS_SIGNATURE_NAME)).unwrap();
    assert!(matches!(release.stage(), Err(UpdateError::Io { .. })));
    assert!(!release.tag_dir().exists());
}

#[test]
fn files_left_in_the_tag_directory_are_never_trusted() {
    let release = release(&release_archive(BINARY));
    let dir = release.tag_dir();
    fs::create_dir_all(dir.join("release")).unwrap();
    let name = archive_name(&tag(TAG));
    fs::write(dir.join(format!("{name}.part")), b"half a download").unwrap();
    fs::write(dir.join(&name), b"a stale archive").unwrap();
    fs::write(dir.join("release/heartwood"), b"a stale binary").unwrap();
    let staged = release.stage().unwrap();
    assert_eq!(fs::read(&staged.files.binary).unwrap(), BINARY);
    assert!(!dir.join(format!("{name}.part")).exists());
}

#[test]
fn a_part_file_is_renamed_only_after_its_checks() {
    let root = TempDir::new("part");
    let staging = Staging::create(root.path(), &tag(TAG)).unwrap();
    let hash = heartwood_primitives::hash::sha256(b"abc");
    // Wrong hash, longer than the cap, not the announced length: nothing is left behind.
    assert_eq!(
        staging.write_checked("a", &b"abd"[..], 10, None, Some(&hash)),
        Err(UpdateError::HashMismatch("a".to_owned()))
    );
    assert!(matches!(
        staging.write_checked("b", &b"abcdef"[..], 5, None, None),
        Err(UpdateError::TooLarge { limit: 5, .. })
    ));
    // A body larger than its announced length (a download's Content-Length) is refused.
    assert!(matches!(
        staging.write_checked("c", &b"abcdef"[..], 100, Some(3), None),
        Err(UpdateError::TooLarge { .. })
    ));
    // A body shorter than its announced length is a download cut short, not a large file.
    assert_eq!(
        staging.write_checked("d", &b"ab"[..], 100, Some(3), None),
        Err(UpdateError::Truncated {
            name: "d".to_owned(),
            expected: 3,
            got: 2
        })
    );
    assert_eq!(fs::read_dir(staging.dir()).unwrap().count(), 0);
    let path = staging
        .write_checked("e", &b"abc"[..], 3, Some(3), Some(&hash))
        .unwrap();
    assert_eq!(fs::read(path).unwrap(), b"abc");
}

/// A source that makes the staging directory unwritable before it hands out the archive, as a full
/// disk would refuse the write.
struct FailingDisk {
    inner: DirSource,
    tag_dir: PathBuf,
}

impl Source for FailingDisk {
    fn open(&mut self, name: &str) -> Result<(Box<dyn Read>, Option<u64>), UpdateError> {
        if name.ends_with(".tar.gz") {
            fs::set_permissions(&self.tag_dir, fs::Permissions::from_mode(0o500)).unwrap();
        }
        self.inner.open(name)
    }
}

#[test]
fn a_write_error_removes_the_tag_directory() {
    let release = release(&release_archive(BINARY));
    let mut source = FailingDisk {
        inner: DirSource(release.source.path().to_path_buf()),
        tag_dir: release.tag_dir(),
    };
    let error = stage_release(
        release.root.path(),
        &tag(TAG),
        &mut source,
        &release.key.trusted(),
    )
    .unwrap_err();
    assert!(matches!(error, UpdateError::Io { .. }), "{error:?}");
    assert!(!release.tag_dir().exists());
    assert!(update_dir(release.root.path()).is_dir());
}

#[test]
fn small_files_have_caps() {
    let dir = TempDir::new("small");
    fs::write(dir.join("big"), vec![0_u8; 100]).unwrap();
    let mut source = DirSource(dir.path().to_path_buf());
    assert!(matches!(
        read_small(&mut source, "big", 99),
        Err(UpdateError::TooLarge { limit: 99, .. })
    ));
    assert_eq!(read_small(&mut source, "big", 100).unwrap().len(), 100);
}

/// A source whose body is shorter than the length it announces, as a cut download is.
struct CutShort;

impl heartwood_update::staging::Source for CutShort {
    fn open(&mut self, _name: &str) -> Result<(Box<dyn Read>, Option<u64>), UpdateError> {
        Ok((Box::new(&b"ab"[..]), Some(5)))
    }
}

#[test]
fn a_small_file_cut_short_is_reported_as_cut_short() {
    assert_eq!(
        read_small(&mut CutShort, "SHA256SUMS", 100),
        Err(UpdateError::Truncated {
            name: "SHA256SUMS".to_owned(),
            expected: 5,
            got: 2
        })
    );
}

fn unpack(entries: &[Entry<'_>], gnu: bool) -> Result<archive::Unpacked, UpdateError> {
    let dir = TempDir::new("unpack");
    fs::write(dir.join("a.tar.gz"), gzip(&tar(entries, gnu))).unwrap();
    fs::create_dir(dir.join("out")).unwrap();
    let outcome = archive::unpack(&dir.join("a.tar.gz"), &dir.join("out"));
    if outcome.is_err() {
        assert_eq!(
            fs::read_dir(dir.join("out")).unwrap().count(),
            0,
            "files left after a refusal"
        );
    }
    outcome.inspect(|unpacked| {
        assert_eq!(fs::read(&unpacked.binary).unwrap(), BINARY);
    })
}

fn four<'a>() -> Vec<Entry<'a>> {
    vec![
        file("heartwood", BINARY),
        file("LICENSE", b"l"),
        file("NOTICE", b"n"),
        file("BUILD-INFO.txt", b"b"),
    ]
}

#[test]
fn the_archive_reader_takes_posix_and_gnu_headers_and_a_dot_directory() {
    assert!(unpack(&four(), true).is_ok());
    assert!(unpack(&four(), false).is_ok());
    let mut dotted = vec![Entry {
        name: "./",
        kind: b'5',
        data: b"",
    }];
    dotted.extend([
        file("./heartwood", BINARY),
        file("./LICENSE", b"l"),
        file("./NOTICE", b"n"),
        file("./BUILD-INFO.txt", b"b"),
    ]);
    assert!(unpack(&dotted, true).is_ok());
}

#[test]
fn a_release_archive_missing_one_of_the_four_files_is_refused() {
    match unpack(&four().into_iter().skip(1).collect::<Vec<_>>(), true) {
        Err(UpdateError::Archive(message)) => {
            assert!(message.contains("no heartwood"), "{message}")
        }
        other => panic!("{other:?}"),
    }
}

/// A release archive as GNU tar writes it, in each of the formats the release script may use.
#[test]
fn a_release_archive_made_with_gnu_tar_is_read() {
    let tar_works = Command::new("tar")
        .arg("--version")
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("GNU tar"));
    if !tar_works {
        eprintln!("GNU tar is not installed: skipped");
        return;
    }
    for format in ["gnu", "ustar"] {
        let dir = TempDir::new("gnu-tar");
        fs::create_dir(dir.join("src")).unwrap();
        for (name, data) in [
            ("heartwood", BINARY),
            ("LICENSE", b"l"),
            ("NOTICE", b"n"),
            ("BUILD-INFO.txt", b"b"),
        ] {
            fs::write(dir.join("src").join(name), data).unwrap();
        }
        let made = Command::new("tar")
            .arg(format!("--format={format}"))
            .args(["-czf"])
            .arg(dir.join("a.tar.gz"))
            .arg("-C")
            .arg(dir.join("src"))
            .args(MEMBERS)
            .status()
            .unwrap();
        assert!(made.success(), "tar --format={format}");
        fs::create_dir(dir.join("out")).unwrap();
        let unpacked = archive::unpack(&dir.join("a.tar.gz"), &dir.join("out")).unwrap();
        assert_eq!(fs::read(&unpacked.binary).unwrap(), BINARY, "{format}");
    }
}

#[test]
fn a_damaged_archive_is_refused() {
    let dir = TempDir::new("damaged");
    let mut raw = tar(&four(), true);
    raw[0] ^= 1; // the first header's name, so its checksum no longer holds
    fs::write(dir.join("bad-sum.tar.gz"), gzip(&raw)).unwrap();
    let cut = tar(&four(), true);
    fs::write(dir.join("cut.tar.gz"), gzip(&cut[..700])).unwrap();
    fs::write(dir.join("not-gzip.tar.gz"), tar(&four(), true)).unwrap();
    for name in ["bad-sum.tar.gz", "cut.tar.gz", "not-gzip.tar.gz"] {
        let out = dir.join(&format!("out-{name}"));
        fs::create_dir(&out).unwrap();
        assert!(
            matches!(
                archive::unpack(&dir.join(name), &out),
                Err(UpdateError::Archive(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn the_staged_binary_must_name_the_release_and_have_no_features() {
    let tag = tag(TAG);
    let good =
        "0.1.0\nrelease: v0.1.0-testnet.3\ntarget: x86_64-linux\nfeatures: none\nstore_schema: 4\n";
    assert_eq!(
        check_staged(good, &tag),
        Ok(StagedFacts { store_schema: 4 })
    );
    let refused = |text: &str, words: &str| match check_staged(text, &tag) {
        Err(UpdateError::Staged(message)) => assert!(message.contains(words), "{message}"),
        other => panic!("{other:?}"),
    };
    refused(&good.replace("testnet.3", "testnet.2"), "v0.1.0-testnet.2");
    refused(
        &good.replace("release: v0.1.0-testnet.3\n", ""),
        "no release stamp",
    );
    refused(
        &good.replace("features: none", "features: devnet"),
        "devnet",
    );
    refused(&good.replace("store_schema: 4\n", ""), "store_schema");
    refused(&format!("{good}release: v0.1.0-testnet.3\n"), "twice");
}
#[test]
fn the_archive_reader_requires_two_tar_end_blocks() {
    let entries = four();
    let mut raw = tar(&entries, true);
    raw.truncate(raw.len() - 512);

    let dir = TempDir::new("one-end-block");
    fs::write(dir.join("bad.tar.gz"), gzip(&raw)).unwrap();
    fs::create_dir(dir.join("out")).unwrap();

    let result = archive::unpack(&dir.join("bad.tar.gz"), &dir.join("out"));
    assert!(matches!(result, Err(UpdateError::Archive(_))));
}

#[test]
fn the_archive_reader_rejects_nonzero_data_after_tar_end() {
    let entries = four();
    let mut raw = tar(&entries, true);
    raw.extend_from_slice(b"unexpected trailing data");

    let dir = TempDir::new("trailing-data");
    fs::write(dir.join("bad.tar.gz"), gzip(&raw)).unwrap();
    fs::create_dir(dir.join("out")).unwrap();

    let result = archive::unpack(&dir.join("bad.tar.gz"), &dir.join("out"));
    assert!(matches!(result, Err(UpdateError::Archive(_))));
}

#[test]
fn the_archive_reader_rejects_incomplete_member_padding() {
    let entries = four();
    let mut raw = tar(&entries, true);
    raw.truncate(512 + entries[0].data.len());

    let dir = TempDir::new("incomplete-padding");
    fs::write(dir.join("bad.tar.gz"), gzip(&raw)).unwrap();
    fs::create_dir(dir.join("out")).unwrap();

    let result = archive::unpack(&dir.join("bad.tar.gz"), &dir.join("out"));
    match result {
        Err(UpdateError::Archive(message)) => {
            assert!(message.contains("incomplete padding"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_archive_reader_rejects_a_corrupted_gzip_trailer() {
    let entries = four();
    let mut compressed = gzip(&tar(&entries, true));
    let crc_position = compressed.len() - 8;
    compressed[crc_position] ^= 0xff;

    let dir = TempDir::new("bad-gzip-trailer");
    fs::write(dir.join("bad.tar.gz"), compressed).unwrap();
    fs::create_dir(dir.join("out")).unwrap();

    let result = archive::unpack(&dir.join("bad.tar.gz"), &dir.join("out"));
    assert!(matches!(result, Err(UpdateError::Archive(_))));
}

