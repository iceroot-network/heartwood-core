//! The atomic replacement of the binary, `heartwood.prev`, `installed.json` and the rollback.

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use heartwood_update::record::InstalledRecord;
use heartwood_update::swap::{
    InstallRequest, KeepOld, check_writable, install, prev_path, resolve_target, rollback,
    rollback_keeping,
};
use heartwood_update::{UpdateError, hex, sha256_file};
use support::{TempDir, tag};

const OLD: &[u8] = b"#!/bin/sh\necho old heartwood\n";
const NEW: &[u8] = b"#!/bin/sh\necho new heartwood\n";

struct Setup {
    dir: TempDir,
    target: PathBuf,
    staged: PathBuf,
    update_dir: PathBuf,
}

fn setup() -> Setup {
    let dir = TempDir::new("swap");
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("data/update/v0.1.0-testnet.3/release")).unwrap();
    let target = dir.join("bin/heartwood");
    fs::write(&target, OLD).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    let staged = dir.join("data/update/v0.1.0-testnet.3/release/heartwood");
    fs::write(&staged, NEW).unwrap();
    let update_dir = dir.join("data/update");
    Setup {
        dir,
        target,
        staged,
        update_dir,
    }
}

impl Setup {
    fn install(&self, keep: KeepOld) -> Result<InstalledRecord, UpdateError> {
        let release = tag("v0.1.0-testnet.3");
        let previous = tag("v0.1.0-testnet.2");
        let request = InstallRequest {
            target: &self.target,
            staged: &self.staged,
            update_dir: &self.update_dir,
            tag: &release,
            previous_tag: Some(&previous),
            now: 1_797_012_000,
        };
        install(&request, keep)
    }

    fn leftovers(&self) -> Vec<String> {
        fs::read_dir(self.dir.join("bin"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect()
    }
}

fn digest(bytes: &[u8]) -> String {
    hex(&heartwood_primitives::hash::sha256(bytes))
}

#[test]
fn install_swaps_the_binary_keeps_the_old_inode_and_records_both() {
    let setup = setup();
    let old_inode = fs::metadata(&setup.target).unwrap().ino();
    let record = setup.install(KeepOld::LinkOrCopy).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(
        fs::metadata(&setup.target).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let prev = prev_path(&setup.target);
    assert_eq!(prev, setup.dir.join("bin/heartwood.prev"));
    assert_eq!(fs::read(&prev).unwrap(), OLD);
    assert_eq!(fs::metadata(&prev).unwrap().ino(), old_inode);
    assert_eq!(
        record,
        InstalledRecord {
            tag: Some("v0.1.0-testnet.3".to_owned()),
            sha256: digest(NEW),
            previous_tag: Some("v0.1.0-testnet.2".to_owned()),
            prev_sha256: Some(digest(OLD)),
            time: 1_797_012_000,
        }
    );
    assert_eq!(
        InstalledRecord::read(&setup.update_dir).unwrap(),
        Some(record)
    );
    let record_mode = fs::metadata(setup.update_dir.join("installed.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(record_mode & 0o777, 0o600);
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
}

#[test]
fn a_process_running_from_the_old_file_keeps_running() {
    let setup = setup();
    // The old binary is a copy of `sleep`, started before the swap.
    fs::copy("/usr/bin/sleep", &setup.target).unwrap();
    let mut child = Command::new(&setup.target).arg("30").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    setup.install(KeepOld::LinkOrCopy).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert!(child.try_wait().unwrap().is_none(), "the old process ended");
    let exe = fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
    assert!(exe.to_string_lossy().ends_with(" (deleted)"), "{exe:?}");
    assert_eq!(
        fs::metadata(format!("/proc/{}/exe", child.id()))
            .unwrap()
            .ino(),
        fs::metadata(prev_path(&setup.target)).unwrap().ino()
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn the_old_binary_is_copied_where_it_cannot_be_linked() {
    let setup = setup();
    let old_inode = fs::metadata(&setup.target).unwrap().ino();
    setup.install(KeepOld::Copy).unwrap();
    let prev = prev_path(&setup.target);
    assert_eq!(fs::read(&prev).unwrap(), OLD);
    assert_ne!(fs::metadata(&prev).unwrap().ino(), old_inode);
    assert_eq!(
        fs::metadata(&prev).unwrap().permissions().mode() & 0o777,
        0o755
    );
    rollback(&setup.target, &setup.update_dir, 1).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
}

#[test]
fn a_failed_later_install_preserves_the_previous_rollback_and_record() {
    for keep in [KeepOld::LinkOrCopy, KeepOld::Copy] {
        let setup = setup();
        let installed = setup.install(keep).unwrap();
        let prev = prev_path(&setup.target);
        let record = setup.update_dir.join("installed.json");
        let bytes = fs::read(&record).unwrap();
        fs::write(&setup.staged, b"another release").unwrap();
        // Refuse the record's temporary file after the next backup is prepared.
        let blocked = setup
            .update_dir
            .join(format!(".installed.json.{}", std::process::id()));
        fs::create_dir(&blocked).unwrap();
        assert!(matches!(setup.install(keep), Err(UpdateError::Io { .. })));
        fs::remove_dir(&blocked).unwrap();
        assert_eq!(fs::read(&record).unwrap(), bytes);
        assert_eq!(
            InstalledRecord::read(&setup.update_dir).unwrap(),
            Some(installed)
        );
        assert_eq!(fs::read(&setup.target).unwrap(), NEW);
        assert_eq!(fs::read(&prev).unwrap(), OLD);
        assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
        rollback(&setup.target, &setup.update_dir, 2).unwrap();
        assert_eq!(fs::read(&setup.target).unwrap(), OLD);
        assert!(!prev.exists());
    }
}

#[test]
fn rollback_restores_the_old_binary_once() {
    let setup = setup();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let record = rollback(&setup.target, &setup.update_dir, 1_797_013_000).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(!prev_path(&setup.target).exists());
    assert_eq!(
        record,
        InstalledRecord {
            tag: Some("v0.1.0-testnet.2".to_owned()),
            sha256: digest(OLD),
            previous_tag: None,
            prev_sha256: None,
            time: 1_797_013_000,
        }
    );
    assert_eq!(
        InstalledRecord::read(&setup.update_dir).unwrap(),
        Some(record)
    );
    assert_eq!(
        rollback(&setup.target, &setup.update_dir, 2),
        Err(UpdateError::Rollback(
            "heartwood.prev is missing".to_owned()
        ))
    );
}

#[test]
fn a_rollback_that_kept_the_replaced_binary_is_undone_whole() {
    let setup = setup();
    let installed = setup.install(KeepOld::LinkOrCopy).unwrap();
    let kept = rollback_keeping(&setup.target, &setup.update_dir, 1_797_013_000).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(!prev_path(&setup.target).exists());
    kept.put_back(&setup.update_dir).unwrap();
    // The new binary is in place, the old one is heartwood.prev, and the record is the install's.
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), OLD);
    assert_eq!(
        InstalledRecord::read(&setup.update_dir).unwrap(),
        Some(installed)
    );
    // Nothing else is left beside the binary, and the rollback can be made again.
    drop(kept);
    let names = fs::read_dir(setup.dir.join("bin")).unwrap().count();
    assert_eq!(names, 2);
    rollback(&setup.target, &setup.update_dir, 2).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
}

#[test]
fn rollback_is_refused_without_prev_or_with_a_changed_prev() {
    let setup = setup();
    assert_eq!(
        rollback(&setup.target, &setup.update_dir, 1),
        Err(UpdateError::Rollback(
            "there is no installed.json: update has installed nothing here".to_owned()
        ))
    );
    setup.install(KeepOld::Copy).unwrap();
    let prev = prev_path(&setup.target);
    fs::write(&prev, b"something else").unwrap();
    assert_eq!(
        rollback(&setup.target, &setup.update_dir, 1),
        Err(UpdateError::Rollback(
            "heartwood.prev does not match the SHA-256 in installed.json".to_owned()
        ))
    );
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    fs::remove_file(&prev).unwrap();
    assert_eq!(
        rollback(&setup.target, &setup.update_dir, 1),
        Err(UpdateError::Rollback(
            "heartwood.prev is missing".to_owned()
        ))
    );
}

#[test]
fn an_unwritable_directory_is_refused_and_nothing_changes() {
    let setup = setup();
    let bin = setup.dir.join("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
    let error = setup.install(KeepOld::LinkOrCopy).unwrap_err();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(&error, UpdateError::Unsafe { reason, .. } if reason.contains("cannot write")),
        "{error:?}"
    );
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(!prev_path(&setup.target).exists());
    assert_eq!(InstalledRecord::read(&setup.update_dir).unwrap(), None);
}

#[test]
fn the_dry_check_refuses_an_unwritable_directory_and_leaves_nothing_behind() {
    let setup = setup();
    check_writable(&setup.target).unwrap();
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    let bin = setup.dir.join("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
    let error = check_writable(&setup.target).unwrap_err();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(&error, UpdateError::Unsafe { reason, .. } if reason.contains("cannot write")),
        "{error:?}"
    );
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
}

#[test]
fn a_directory_that_allows_replacement_but_cannot_be_synced_fails_preflight() {
    let setup = setup();
    let bin = setup.dir.join("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o300)).unwrap();
    let result = check_writable(&setup.target);
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(result.is_err());
    assert!(setup.leftovers().is_empty());
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
}

#[test]
fn the_temporary_file_is_removed_after_a_failed_write() {
    let setup = setup();
    fs::remove_file(&setup.staged).unwrap();
    assert!(matches!(
        setup.install(KeepOld::LinkOrCopy),
        Err(UpdateError::Io { .. })
    ));
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    // A failure after the write (the old binary cannot be read to keep it) cleans up too.
    let missing = setup.dir.join("bin/gone");
    let staged = setup.dir.join("data/new");
    fs::write(&staged, NEW).unwrap();
    let tag = tag("v0.1.0-testnet.3");
    let request = InstallRequest {
        target: &missing,
        staged: &staged,
        update_dir: &setup.update_dir,
        tag: &tag,
        previous_tag: None,
        now: 1,
    };
    assert!(install(&request, KeepOld::LinkOrCopy).is_err());
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
}

#[test]
fn the_target_is_the_resolved_file_never_a_link_or_a_deleted_path() {
    let setup = setup();
    let link = setup.dir.join("heartwood-link");
    std::os::unix::fs::symlink(&setup.target, &link).unwrap();
    assert_eq!(
        resolve_target(&link).unwrap(),
        fs::canonicalize(&setup.target).unwrap()
    );
    let deleted = PathBuf::from(format!("{} (deleted)", setup.target.display()));
    assert!(matches!(
        resolve_target(&deleted),
        Err(UpdateError::Unsafe { reason, .. }) if reason.contains("deleted")
    ));
    assert!(matches!(
        resolve_target(&setup.dir.join("bin")),
        Err(UpdateError::Unsafe { reason, .. }) if reason.contains("regular file")
    ));
    assert!(
        matches!(resolve_target(Path::new("/usr/bin/sleep")), Err(UpdateError::Unsafe { reason, .. }) if reason.contains("package manager"))
    );
    // The swap of a resolved link leaves the link in place, pointing at the new file.
    let target = resolve_target(&link).unwrap();
    let tag = tag("v0.1.0-testnet.3");
    let request = InstallRequest {
        target: &target,
        staged: &setup.staged,
        update_dir: &setup.update_dir,
        tag: &tag,
        previous_tag: None,
        now: 1,
    };
    install(&request, KeepOld::LinkOrCopy).unwrap();
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&link).unwrap(), NEW);
    assert_eq!(
        sha256_file(&link).unwrap(),
        heartwood_primitives::hash::sha256(NEW)
    );
}

#[test]
fn a_missing_staged_binary_is_named_by_its_own_path() {
    let setup = setup();
    fs::remove_file(&setup.staged).unwrap();
    match setup.install(KeepOld::LinkOrCopy) {
        Err(UpdateError::Io { path, .. }) => assert_eq!(path, setup.staged.display().to_string()),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(setup.leftovers().is_empty());
}
