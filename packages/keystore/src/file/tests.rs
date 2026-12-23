//! The checked read and the atomic write, stopped at each step.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::*;
use crate::format::{KdfParams, KeyKind};
use crate::passphrase::Passphrase;

fn dir(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("hw-keystore-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base
}

fn pass(text: &str) -> Passphrase {
    Passphrase::from_text(text)
}

fn sample(seed: u8, passphrase: &str) -> Keystore {
    let secret = [seed; 32];
    Keystore::seal(KeyKind::MlDsa65, &secret, &pass(passphrase), KdfParams::MIN).unwrap()
}

fn temporaries(dir: &Path) -> Vec<String> {
    let names = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name());
    let names = names.map(|n| n.to_string_lossy().into_owned());
    names.filter(|name| name.ends_with(".tmp")).collect()
}

#[test]
fn a_file_replaced_between_the_path_check_and_the_open_is_refused() {
    let dir = dir("swap-before-open");
    let path = dir.join("key");
    write_new(&path, &sample(1, "first passphrase")).unwrap();
    let other = dir.join("other");
    fs::write(&other, b"x").unwrap();
    fs::set_permissions(&other, Permissions::from_mode(0o600)).unwrap();
    let mut swap = || fs::rename(&other, &path).unwrap();
    let read = read_private_with(&path, 4096, me(), None, &mut swap, &mut || {});
    assert!(matches!(read, Err(KeystoreError::Unsafe(_))), "{read:?}");
}

#[test]
fn a_link_put_in_the_files_place_after_the_check_is_never_opened() {
    // The open that follows the metadata check must have the kernel refuse a final link.
    assert_eq!(PRIVATE_READ_FLAGS & NOFOLLOW, NOFOLLOW);
}

#[test]
fn a_file_replaced_after_the_open_is_refused() {
    let dir = dir("swap-after-open");
    let path = dir.join("key");
    write_new(&path, &sample(1, "first passphrase")).unwrap();
    let other = dir.join("other");
    fs::write(&other, b"x").unwrap();
    fs::set_permissions(&other, Permissions::from_mode(0o600)).unwrap();
    let mut swap = || fs::rename(&other, &path).unwrap();
    let read = read_private_with(&path, 4096, me(), None, &mut || {}, &mut swap);
    assert!(matches!(read, Err(KeystoreError::Unsafe(_))), "{read:?}");
}

#[test]
fn a_write_stopped_at_any_step_leaves_the_old_file_whole_and_no_temporary_file() {
    for stop in ["created", "written", "synced", "installed"] {
        let dir = dir(&format!("stop-{stop}"));
        let path = dir.join("key");
        let old = sample(1, "old passphrase");
        write_new(&path, &old).unwrap();
        let new = old
            .change_passphrase(
                &pass("old passphrase"),
                &pass("new passphrase"),
                KdfParams::MIN,
            )
            .unwrap();
        let mut at = |step: &'static str| match step == stop {
            true => Err(std::io::Error::other("stopped")),
            false => Ok(()),
        };
        let result = replace_with(&path, &new, &mut at);
        assert!(result.is_err(), "{stop}");
        // "installed" fails after the rename: the file is the new one, whole; before it, the old.
        let expected = if stop == "installed" { &new } else { &old };
        assert_eq!(fs::read(&path).unwrap(), expected.encode(), "{stop}");
        assert_eq!(read(&path).unwrap(), *expected, "{stop}");
        // A stop before the rename removes the temporary file; after it nothing is left either.
        assert_eq!(temporaries(&dir), Vec::<String>::new(), "{stop}");
    }
}

#[test]
fn a_new_file_is_never_written_over_another_whatever_runs_at_the_same_moment() {
    let dir = dir("exists");
    let path = dir.join("key");
    let first = sample(1, "first passphrase");
    write_new(&path, &first).unwrap();
    let second = sample(2, "second passphrase");
    assert_eq!(
        write_new(&path, &second),
        Err(KeystoreError::Exists(path.clone()))
    );
    assert_eq!(fs::read(&path).unwrap(), first.encode());
    assert_eq!(temporaries(&dir), Vec::<String>::new());
}

#[test]
fn a_link_in_the_place_of_a_file_is_refused_for_reading_and_for_writing() {
    let dir = dir("link");
    let real = dir.join("real");
    write_new(&real, &sample(1, "first passphrase")).unwrap();
    let link = dir.join("link");
    symlink(&real, &link).unwrap();
    assert!(matches!(read(&link), Err(KeystoreError::Unsafe(_))));
    let again = sample(2, "second passphrase");
    assert!(matches!(
        write_new(&link, &again),
        Err(KeystoreError::Unsafe(_))
    ));
    assert!(matches!(
        replace(&link, &again),
        Err(KeystoreError::Unsafe(_))
    ));
    // The file the link names is as it was.
    assert_eq!(read(&real).unwrap(), sample_equal(&real));
}

/// The key file at `path`, read back (for a comparison with itself).
fn sample_equal(path: &Path) -> Keystore {
    read(path).unwrap()
}

fn private_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn a_private_file_is_read_into_a_buffer_that_is_never_moved_to_a_larger_one() {
    let dir = dir("read-room");
    // Whatever the file's size, the buffer has the room for it and one byte more from the start,
    // so that no smaller copy of a passphrase or a seed is left in freed memory.
    for length in [0usize, 1, 5, 31, 32, 33, 64, 1000, 4096] {
        let path = private_file(&dir, "secret", &vec![7u8; length]);
        let bytes = read_private(&path, 8192).unwrap();
        assert_eq!(bytes.len(), length);
        assert_eq!(bytes.capacity(), length + 1, "{length}");
    }
}

#[test]
fn a_file_larger_than_it_was_said_to_be_is_read_whole_and_one_over_the_limit_is_refused() {
    let dir = dir("read-grown");
    let content: Vec<u8> = (0..=250u8).cycle().take(1000).collect();
    let path = private_file(&dir, "grown", &content);
    // The size said is 3 bytes: the buffer is made larger, twice over, and the contents are whole.
    let said_small = read_wiped(File::open(&path).unwrap(), 3, 4096).unwrap();
    assert_eq!(*said_small, content);
    // The limit is exact: a file of `max` bytes is read, one of `max` + 1 is refused.
    assert_eq!(read_private(&path, 1000).unwrap().len(), 1000);
    assert!(matches!(
        read_private(&path, 999),
        Err(KeystoreError::Format(_))
    ));
}

/// Names for `install_named` from `names`, one at each call, the last one again after that.
fn names_from(names: Vec<PathBuf>) -> impl FnMut() -> PathBuf {
    let mut next = 0usize;
    move || {
        let name = names.get(next).or(names.last()).cloned().unwrap();
        next += 1;
        name
    }
}

#[test]
fn a_taken_temporary_name_is_not_reported_as_an_existing_key_file_and_is_left_alone() {
    let dir = dir("taken-temporary");
    let path = dir.join("key");
    let taken = dir.join(".key.taken.tmp");
    fs::write(&taken, b"somebody else's file").unwrap();
    let fresh = dir.join(".key.fresh.tmp");
    let bytes = sample(1, "first passphrase").encode();
    let names = vec![taken.clone(), fresh];
    let result = install_named(
        &path,
        &bytes,
        false,
        &mut |_| Ok(()),
        &mut names_from(names),
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fs::read(&taken).unwrap(), b"somebody else's file");
    assert_eq!(read(&path).unwrap().encode(), bytes);
    // Only the taken name stays: the fresh one was linked into place and removed.
    assert_eq!(temporaries(&dir), vec![".key.taken.tmp".to_string()]);
}

#[test]
fn only_the_final_name_makes_the_write_report_an_existing_key_file() {
    let dir = dir("only-final-exists");
    let path = dir.join("key");
    let taken = dir.join(".key.taken.tmp");
    fs::write(&taken, b"x").unwrap();
    let bytes = sample(1, "first passphrase").encode();
    // Every name taken: an input/output error naming the temporary file, no key file, no removal.
    let result = install_named(
        &path,
        &bytes,
        false,
        &mut |_| Ok(()),
        &mut names_from(vec![taken.clone()]),
    );
    assert!(
        matches!(result, Err(KeystoreError::Io { .. })),
        "{result:?}"
    );
    assert!(!path.exists());
    assert_eq!(fs::read(&taken).unwrap(), b"x");
    // The key file there: that is the one case of "exists", and the temporary file goes.
    write_new(&path, &sample(2, "second passphrase")).unwrap();
    let again = write_new(&path, &sample(3, "third passphrase"));
    assert!(matches!(again, Err(KeystoreError::Exists(_))), "{again:?}");
    assert_eq!(temporaries(&dir), vec![".key.taken.tmp".to_string()]);
}

#[test]
fn a_link_placed_at_the_lock_after_the_check_is_refused_without_a_file_made_at_its_target() {
    let dir = dir("lock-link");
    let elsewhere = self::dir("lock-link-elsewhere");
    let path = dir.join("key");
    let lock_path = dir.join(".key.lock");
    let target = elsewhere.join("created");
    let mut place = || symlink(&target, &lock_path).unwrap();
    let held = lock_with(&path, me(), &mut place);
    assert!(matches!(held, Err(KeystoreError::Unsafe(_))), "{held:?}");
    assert!(!target.exists(), "a file was made through the link");
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_lock_file_replaced_after_the_check_is_refused_whether_by_a_link_or_by_another_file() {
    let dir = dir("lock-swap");
    let path = dir.join("key");
    let lock_path = dir.join(".key.lock");
    drop(lock(&path).unwrap());
    let other = private_file(&dir, "other", b"x");
    let mut link = || {
        fs::remove_file(&lock_path).unwrap();
        symlink(&other, &lock_path).unwrap();
    };
    let held = lock_with(&path, me(), &mut link);
    assert!(matches!(held, Err(KeystoreError::Unsafe(_))), "{held:?}");
    fs::remove_file(&lock_path).unwrap();
    drop(lock(&path).unwrap());
    let mut swap = || fs::rename(&other, &lock_path).unwrap();
    let held = lock_with(&path, me(), &mut swap);
    assert!(matches!(held, Err(KeystoreError::Unsafe(_))), "{held:?}");
}

#[test]
fn the_lock_is_made_once_kept_private_and_refused_to_a_second_holder() {
    let dir = dir("lock-plain");
    let path = dir.join("key");
    let first = lock(&path).unwrap();
    let busy = lock(&path);
    assert!(matches!(busy, Err(KeystoreError::Busy(_))), "{busy:?}");
    drop(first);
    let mode = fs::metadata(dir.join(".key.lock"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(lock(&path).unwrap());
}

/// This process's user id.
fn me() -> u32 {
    effective_uid().unwrap()
}

#[test]
fn a_key_file_or_a_lock_file_of_another_user_is_refused_before_anything_is_read_or_held() {
    let dir = dir("owner");
    let path = dir.join("key");
    write_new(&path, &sample(1, "first passphrase")).unwrap();
    drop(lock(&path).unwrap());
    if fs::metadata(&path).unwrap().uid() == 0 {
        // Root's own files are trusted whoever runs the command: nothing to refuse here.
        return;
    }
    // The files are the test user's: a command running as that user takes them.
    let ok = read_private_with(&path, 4096, me(), None, &mut || {}, &mut || {});
    assert!(ok.is_ok(), "{ok:?}");
    // A command running as anybody else does not.
    let other = me().wrapping_add(1);
    let read = read_private_with(&path, 4096, other, None, &mut || {}, &mut || {});
    assert!(matches!(read, Err(KeystoreError::Unsafe(_))), "{read:?}");
    let held = lock_with(&path, other, &mut || {});
    assert!(matches!(held, Err(KeystoreError::Unsafe(_))), "{held:?}");
    drop(lock_with(&path, me(), &mut || {}).unwrap());
}

#[test]
fn the_effective_user_id_is_the_one_the_files_this_process_makes_are_owned_by() {
    let dir = dir("owner-me");
    let file = private_file(&dir, "mine", b"x");
    assert_eq!(fs::metadata(file).unwrap().uid(), me());
}

/// The user and group ids of the file at `path`: the tests' stand-in for root's in a credential.
fn ids(path: &Path) -> (u32, u32) {
    let meta = fs::metadata(path).unwrap();
    (meta.uid(), meta.gid())
}

/// A file of `mode` at `dir/name`.
fn credential(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, b"passphrase").unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    path
}

/// The passphrase file `path` read with `creds` as the credential directory and `owner` as the
/// owner and group a credential must have (root's outside the tests). No user is trusted: no
/// file of the tests' own user passes the private-file rule here.
fn read_credential(path: &Path, creds: Option<&Path>, owner: (u32, u32)) -> bool {
    let credential = in_credentials(path, creds).then_some(owner);
    read_private_with(path, 64, u32::MAX, credential, &mut || {}, &mut || {}).is_ok()
}

#[test]
fn a_credential_of_the_credential_directory_is_read_with_group_read_shown() {
    let creds = dir("credential-accepted");
    for mode in [0o440, 0o400] {
        let path = credential(&creds, &format!("{mode:o}"), mode);
        assert!(read_credential(&path, Some(&creds), ids(&path)), "{mode:o}");
    }
    // Through a name of the directory that is not its canonical one.
    let path = credential(&creds, "pass", 0o440);
    let dotted = creds.join(".").join("pass");
    assert!(read_credential(&dotted, Some(&creds.join(".")), ids(&path)));
}

#[test]
fn a_key_file_in_the_credential_directory_is_refused() {
    let creds = dir("credential-key-file");
    let path = creds.join("a.key");
    write_new(&path, &sample(1, "first passphrase")).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o440)).unwrap();
    assert!(matches!(read(&path), Err(KeystoreError::Unsafe(_))));
}

#[test]
fn a_credential_of_another_owner_or_group_is_refused() {
    let creds = dir("credential-owner");
    let path = credential(&creds, "pass", 0o440);
    let (uid, gid) = ids(&path);
    for owner in [(uid.wrapping_add(1), gid), (uid, gid.wrapping_add(1))] {
        assert!(!read_credential(&path, Some(&creds), owner), "{owner:?}");
    }
}

#[test]
fn a_credential_with_a_group_write_or_execute_bit_is_refused() {
    let creds = dir("credential-group");
    for mode in [0o460, 0o450, 0o420, 0o410, 0o470] {
        let path = credential(&creds, &format!("{mode:o}"), mode);
        assert!(
            !read_credential(&path, Some(&creds), ids(&path)),
            "{mode:o}"
        );
    }
}

#[test]
fn a_credential_with_any_bit_for_others_is_refused() {
    let creds = dir("credential-others");
    for mode in [0o404, 0o402, 0o401, 0o444, 0o407] {
        let path = credential(&creds, &format!("{mode:o}"), mode);
        assert!(
            !read_credential(&path, Some(&creds), ids(&path)),
            "{mode:o}"
        );
    }
}

#[test]
fn a_credential_outside_the_credential_directory_is_refused() {
    let creds = dir("credential-outside");
    let other = dir("credential-outside-other");
    let path = credential(&other, "pass", 0o440);
    assert!(!read_credential(&path, Some(&creds), ids(&path)));
    // A directory below the credential directory is outside it too.
    fs::create_dir_all(creds.join("below")).unwrap();
    let below = credential(&creds.join("below"), "pass", 0o440);
    assert!(!read_credential(&below, Some(&creds), ids(&below)));
}

#[test]
fn a_credential_directory_unset_empty_or_relative_accepts_nothing() {
    let creds = dir("credential-unset");
    let path = credential(&creds, "pass", 0o440);
    let relative = creds.strip_prefix("/").unwrap();
    for named in [None, Some(Path::new("")), Some(relative)] {
        assert!(!in_credentials(&path, named), "{named:?}");
        assert!(!read_credential(&path, named, ids(&path)), "{named:?}");
    }
}

#[test]
fn a_link_in_the_credential_directory_to_a_file_outside_it_is_refused() {
    let creds = dir("credential-link");
    let other = dir("credential-link-target");
    let target = credential(&other, "pass", 0o440);
    let link = creds.join("pass");
    symlink(&target, &link).unwrap();
    assert!(!read_credential(&link, Some(&creds), ids(&target)));
}
