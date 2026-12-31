//! The atomic replacement of the binary, `heartwood.prev`, `installed.json` and the rollback.

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use heartwood_update::record::InstalledRecord;
use heartwood_update::swap::{
    InstallRequest, KeepOld, check_writable, install, install_keeping, prev_path, resolve_target,
    rollback, rollback_keeping,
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

/// The parent starts a copy of this test executable under the installed name. Keep its inode
/// in use until the parent reaps the child, even if the host uses a multicall utility suite.
#[test]
fn hold_executable_open() {
    if std::env::var_os("HEARTWOOD_TEST_HOLD_EXE").is_some() {
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[test]
fn a_process_running_from_the_old_file_keeps_running() {
    let setup = setup();
    fs::copy(std::env::current_exe().unwrap(), &setup.target).unwrap();
    let mut child = Command::new(&setup.target)
        .args(["--exact", "hold_executable_open"])
        .env("HEARTWOOD_TEST_HOLD_EXE", "1")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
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
fn an_install_undone_after_its_swap_keeps_the_earlier_rollback_copy_and_record() {
    const THIRD: &[u8] = b"#!/bin/sh\necho third heartwood\n";
    let setup = setup();
    let first = setup.install(KeepOld::LinkOrCopy).unwrap();
    // A second install, undone after the binary was replaced (its restart failed).
    fs::write(&setup.staged, THIRD).unwrap();
    let (release, previous) = (tag("v0.1.0-testnet.4"), tag("v0.1.0-testnet.3"));
    let request = InstallRequest {
        target: &setup.target,
        staged: &setup.staged,
        update_dir: &setup.update_dir,
        tag: &release,
        previous_tag: Some(&previous),
        now: 1_797_014_000,
    };
    let installed = install_keeping(&request, KeepOld::LinkOrCopy).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), THIRD);
    installed.put_back(&setup.update_dir).unwrap();
    drop(installed);
    // The second release is in place, the first is heartwood.prev, and the record is the first
    // install's, so that `update --rollback` brings the first back.
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), OLD);
    let record = InstalledRecord::read(&setup.update_dir).unwrap();
    assert_eq!(record, Some(first));
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    rollback(&setup.target, &setup.update_dir, 2).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    // Control: an install that ends well drops the earlier copy, and its rollback brings back the
    // binary it replaced.
    fs::write(&setup.staged, NEW).unwrap();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    fs::write(&setup.staged, THIRD).unwrap();
    drop(install_keeping(&request, KeepOld::LinkOrCopy).unwrap());
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), NEW);
    rollback(&setup.target, &setup.update_dir, 3).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
}

/// The dot files in the update directory: the temporary names of a record, its second name.
fn update_dir_leftovers(setup: &Setup) -> Vec<String> {
    fs::read_dir(&setup.update_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect()
}

/// The undo of an install needs no room on the disk: the earlier record is kept under a second
/// name until the run ends and is put back by a rename. Here no record can be written (a directory
/// holds the record's temporary name), as on a full disk.
#[test]
fn an_install_is_undone_where_no_record_can_be_written() {
    const THIRD: &[u8] = b"#!/bin/sh\necho third heartwood\n";
    let setup = setup();
    let first = setup.install(KeepOld::LinkOrCopy).unwrap();
    fs::write(&setup.staged, THIRD).unwrap();
    let (release, previous) = (tag("v0.1.0-testnet.4"), tag("v0.1.0-testnet.3"));
    let request = InstallRequest {
        target: &setup.target,
        staged: &setup.staged,
        update_dir: &setup.update_dir,
        tag: &release,
        previous_tag: Some(&previous),
        now: 1_797_014_000,
    };
    let blocked = (setup.update_dir).join(format!(".installed.json.{}", std::process::id()));
    let installed = install_keeping(&request, KeepOld::LinkOrCopy).unwrap();
    fs::create_dir(&blocked).unwrap();
    let undone = installed.put_back(&setup.update_dir);
    drop(installed);
    fs::remove_dir(&blocked).unwrap();
    undone.unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), OLD);
    let record = InstalledRecord::read(&setup.update_dir).unwrap();
    assert_eq!(record, Some(first.clone()));
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    let left = update_dir_leftovers(&setup);
    assert!(left.is_empty(), "{left:?}");
    // A reinstall undone the same way: only the record is put back.
    fs::write(&setup.staged, NEW).unwrap();
    let installed = setup.reinstall(1_797_015_000);
    fs::create_dir(&blocked).unwrap();
    let undone = installed.put_back(&setup.update_dir);
    drop(installed);
    fs::remove_dir(&blocked).unwrap();
    undone.unwrap();
    assert_eq!(
        InstalledRecord::read(&setup.update_dir).unwrap(),
        Some(first)
    );
    let left = update_dir_leftovers(&setup);
    assert!(left.is_empty(), "{left:?}");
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
fn rollback_is_refused_when_the_binary_in_place_is_not_the_recorded_one() {
    let setup = setup();
    setup.install(KeepOld::Copy).unwrap();
    // Another binary put in place by hand, as a new file (the record still names the update's).
    let other = setup.dir.join("bin/hand-built");
    fs::write(&other, b"#!/bin/sh\necho hand-built heartwood\n").unwrap();
    fs::rename(&other, &setup.target).unwrap();
    let refused = Err(UpdateError::Rollback(
        "the binary in place is not the one recorded".to_owned(),
    ));
    assert_eq!(
        rollback_keeping(&setup.target, &setup.update_dir, 1).map(|k| k.after.clone()),
        refused
    );
    assert_eq!(
        fs::read(&setup.target).unwrap(),
        b"#!/bin/sh\necho hand-built heartwood\n"
    );
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), OLD);
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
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

/// An install over a `heartwood.prev` that is already a link of `heartwood` leaves no temporary
/// name: the rename between two links of one file changes nothing.
#[test]
fn an_install_over_a_prev_that_is_a_link_of_the_binary_leaves_nothing_behind() {
    for keep in [KeepOld::LinkOrCopy, KeepOld::Copy] {
        let setup = setup();
        let prev = prev_path(&setup.target);
        fs::hard_link(&setup.target, &prev).unwrap();
        setup.install(keep).unwrap();
        assert_eq!(fs::read(&setup.target).unwrap(), NEW);
        assert_eq!(fs::read(&prev).unwrap(), OLD);
        assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    }
}

/// A process number no test runs as.
const GONE: &str = "4000000001";

/// The temporary files an update stopped before its end left are removed by the next install,
/// under the update lock; another dot file beside the binary is left.
#[test]
fn an_install_removes_the_temporary_files_a_stopped_update_left() {
    let setup = setup();
    let bin = setup.dir.join("bin");
    for what in ["new", "prev", "undo", "probe", "prev.prev"] {
        fs::write(bin.join(format!(".heartwood.{what}.{GONE}")), OLD).unwrap();
    }
    fs::write(bin.join(".heartwood.notes"), b"kept").unwrap();
    fs::write(bin.join(format!(".heartwood.other.{GONE}")), b"kept").unwrap();
    // The second name of an earlier record, kept by an install for its undo.
    fs::create_dir_all(&setup.update_dir).unwrap();
    let saved = format!(".installed.json.saved.{GONE}");
    fs::write(setup.update_dir.join(&saved), b"{}").unwrap();
    fs::write(setup.update_dir.join(".installed.json.notes"), b"kept").unwrap();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let mut left = setup.leftovers();
    left.sort();
    assert_eq!(
        left,
        [".heartwood.notes", &format!(".heartwood.other.{GONE}")]
    );
    assert_eq!(update_dir_leftovers(&setup), [".installed.json.notes"]);
}

/// A `.saved` file is the `heartwood.prev` an install set aside. When it, and not `heartwood.prev`,
/// is the previous binary `installed.json` names, it is put back, and the rollback works; when
/// `heartwood.prev` is that binary, the saved file goes; when neither is, the saved file is left.
#[test]
fn a_saved_prev_is_put_back_when_it_is_the_recorded_one_and_removed_when_not() {
    let setup = setup();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let prev = prev_path(&setup.target);
    let saved = setup.dir.join(&format!("bin/.heartwood.saved.{GONE}"));
    // Stopped after `heartwood.prev` was set aside and replaced, before the record was written.
    fs::rename(&prev, &saved).unwrap();
    fs::write(&prev, NEW).unwrap();
    rollback(&setup.target, &setup.update_dir, 2).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());

    let setup = self::setup();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let saved = setup.dir.join(&format!("bin/.heartwood.saved.{GONE}"));
    fs::write(&saved, b"an older binary").unwrap();
    let kept = rollback_keeping(&setup.target, &setup.update_dir, 2).unwrap();
    assert!(!saved.exists());
    drop(kept);

    let setup = self::setup();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let prev = prev_path(&setup.target);
    fs::write(&prev, b"changed").unwrap();
    let saved = setup.dir.join(&format!("bin/.heartwood.saved.{GONE}"));
    fs::write(&saved, b"an older binary").unwrap();
    assert!(rollback(&setup.target, &setup.update_dir, 2).is_err());
    assert_eq!(fs::read(&saved).unwrap(), b"an older binary");
}

impl Setup {
    /// The install of the staged binary as `v0.1.0-testnet.3`, the release this file says is in
    /// place, kept until the run ends: what `heartwood update --reinstall` makes.
    fn reinstall(&self, now: u64) -> heartwood_update::swap::Installed {
        let release = tag("v0.1.0-testnet.3");
        let request = InstallRequest {
            target: &self.target,
            staged: &self.staged,
            update_dir: &self.update_dir,
            tag: &release,
            previous_tag: Some(&release),
            now,
        };
        install_keeping(&request, KeepOld::LinkOrCopy).unwrap()
    }
}

#[test]
fn a_reinstall_keeps_the_way_back_and_its_undo_puts_back_the_record_only() {
    let setup = setup();
    let first = setup.install(KeepOld::LinkOrCopy).unwrap();
    let prev = prev_path(&setup.target);
    // Two reinstalls in a row: the binary in place again, heartwood.prev and the way back kept.
    for now in [1_797_013_000, 1_797_014_000] {
        drop(setup.reinstall(now));
        assert_eq!(fs::read(&setup.target).unwrap(), NEW);
        assert_eq!(fs::read(&prev).unwrap(), OLD);
        let record = InstalledRecord::read(&setup.update_dir).unwrap().unwrap();
        let kept = InstalledRecord {
            time: now,
            ..first.clone()
        };
        assert_eq!(record, kept);
        assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    }
    // A reinstall undone after a failed restart: nothing to rename back, the record is put back.
    let before = InstalledRecord::read(&setup.update_dir).unwrap();
    let installed = setup.reinstall(1_797_015_000);
    installed.put_back(&setup.update_dir).unwrap();
    drop(installed);
    assert_eq!(InstalledRecord::read(&setup.update_dir).unwrap(), before);
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(fs::read(&prev).unwrap(), OLD);
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    // The rollback goes back to the release before, once.
    let back = rollback(&setup.target, &setup.update_dir, 2).unwrap();
    assert_eq!(back.tag.as_deref(), Some("v0.1.0-testnet.2"));
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(rollback(&setup.target, &setup.update_dir, 3).is_err());
}

#[test]
fn a_reinstall_over_a_binary_put_in_place_by_hand_records_no_way_back() {
    const HAND: &[u8] = b"#!/bin/sh\necho hand-built heartwood\n";
    let setup = setup();
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let other = setup.dir.join("bin/hand-built");
    fs::write(&other, HAND).unwrap();
    fs::rename(&other, &setup.target).unwrap();
    fs::write(&setup.staged, HAND).unwrap();
    drop(setup.reinstall(1_797_013_000));
    let record = InstalledRecord::read(&setup.update_dir).unwrap().unwrap();
    assert_eq!((record.sha256, record.prev_sha256), (digest(HAND), None));
    assert_eq!(record.previous_tag, None);
    assert!(rollback(&setup.target, &setup.update_dir, 2).is_err());
    assert_eq!(fs::read(&setup.target).unwrap(), HAND);
}

/// What a rollback leaves when it is broken off between its record and its rename (a power cut, a
/// kill): the record names the earlier release as installed and no previous binary, the new
/// binary is still in place, and `heartwood.prev` is the earlier release.
fn broken_off_rollback(setup: &Setup) -> InstalledRecord {
    setup.install(KeepOld::LinkOrCopy).unwrap();
    let back = InstalledRecord {
        tag: Some("v0.1.0-testnet.2".to_owned()),
        sha256: digest(OLD),
        previous_tag: None,
        prev_sha256: None,
        time: 1_797_013_000,
    };
    back.write(&setup.update_dir).unwrap();
    // The rollback's copy of the binary it replaces, left by the process that was ended.
    fs::write(setup.dir.join("bin/.heartwood.undo.4194300"), NEW).unwrap();
    back
}

#[test]
fn a_rollback_broken_off_between_its_record_and_its_rename_is_finished_by_the_next_one() {
    let setup = setup();
    let back = broken_off_rollback(&setup);
    let kept = rollback_keeping(&setup.target, &setup.update_dir, 1_797_014_000).unwrap();
    // The earlier release is in place, no heartwood.prev is left, and the record is kept.
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    assert!(!prev_path(&setup.target).exists());
    assert_eq!(kept.after, back);
    assert_eq!(
        InstalledRecord::read(&setup.update_dir).unwrap(),
        Some(back.clone())
    );
    // Undone, as when its restart fails: the new binary in place, the earlier one heartwood.prev,
    // and a record that names both, so that the rollback can be made again.
    kept.put_back(&setup.update_dir).unwrap();
    drop(kept);
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
    assert_eq!(fs::read(prev_path(&setup.target)).unwrap(), OLD);
    assert!(setup.leftovers().is_empty(), "{:?}", setup.leftovers());
    rollback(&setup.target, &setup.update_dir, 2).unwrap();
    assert_eq!(fs::read(&setup.target).unwrap(), OLD);
    // A second rollback finds nothing to finish and is refused.
    assert_eq!(
        rollback(&setup.target, &setup.update_dir, 3),
        Err(UpdateError::Rollback(
            "heartwood.prev is missing".to_owned()
        ))
    );
}

#[test]
fn a_broken_off_rollback_is_not_finished_without_the_recorded_binary() {
    let setup = setup();
    broken_off_rollback(&setup);
    let prev = prev_path(&setup.target);
    fs::remove_file(&prev).unwrap();
    assert!(rollback(&setup.target, &setup.update_dir, 1).is_err());
    fs::write(&prev, b"something else").unwrap();
    assert!(rollback(&setup.target, &setup.update_dir, 1).is_err());
    assert_eq!(fs::read(&setup.target).unwrap(), NEW);
}
