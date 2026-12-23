//! The anchor file on plain values: every file is written by [`super::write`], and the cases that
//! differ only by the file system (a mode, a link, a directory) change the file system and never a
//! byte of a file.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_database::Settings;

use super::{AnchorRecord, FILE_NAME, Owed, Unrecorded, owed_at, read, temporary, write};

thread_local! {
    /// The steps passed so far, and the step (counted from 1) where the write is stopped.
    static STEPS: RefCell<(Vec<&'static str>, Option<usize>)> = const { RefCell::new((Vec::new(), None)) };
}

/// What a system that gives nothing new still does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// No new file (no inode): a file that is there is still opened and read.
    NoFile,
    /// No descriptor: no file is opened at all, so a marker that is there is not read either,
    /// while its place can still be looked at.
    NoDescriptor,
}

thread_local! {
    /// The fault under which every step fails, when there is one.
    static EXHAUSTED: RefCell<Option<Fault>> = const { RefCell::new(None) };
}

thread_local! {
    /// A marker looked at at every step of a write, and what it held at each.
    static WATCHED: RefCell<Option<(PathBuf, Vec<Option<Owed>>)>> = const { RefCell::new(None) };
}

/// The test seam behind [`super::step`]: records the step (and what the watched marker holds
/// there) and fails at the chosen one, as a process killed there would stop. The reading of a
/// marker is no step of a write: it is not recorded, and fails only where no file is opened.
pub(super) fn step(name: &'static str) -> std::io::Result<()> {
    let fault = EXHAUSTED.with(|exhausted| *exhausted.borrow());
    if name == "reading" {
        return match fault {
            Some(Fault::NoDescriptor) => Err(std::io::Error::other(NO_DESCRIPTOR)),
            _ => Ok(()),
        };
    }
    WATCHED.with(|watched| {
        if let Some((marker, seen)) = watched.borrow_mut().as_mut() {
            seen.push(owed_at(marker).expect("the marker's place"));
        }
    });
    STEPS.with(|steps| {
        let mut steps = steps.borrow_mut();
        steps.0.push(name);
        match steps.1 == Some(steps.0.len()) || fault.is_some() {
            true => Err(std::io::Error::other(STOPPED)),
            false => Ok(()),
        }
    })
}

/// Run `f` with the write stopped at step `kill` (none with `None`); the steps it passed.
fn steps_of<T>(kill: Option<usize>, f: impl FnOnce() -> T) -> (T, Vec<&'static str>) {
    STEPS.with(|steps| *steps.borrow_mut() = (Vec::new(), kill));
    let result = f();
    let passed = STEPS.with(|steps| std::mem::take(&mut steps.borrow_mut().0));
    STEPS.with(|steps| steps.borrow_mut().1 = None);
    (result, passed)
}

/// The error of a step that is stopped.
const STOPPED: &str = "stopped by the crash test";

/// The error of a marker's read where no file is opened.
const NO_DESCRIPTOR: &str = "no descriptor is given to the crash test";

/// Run `f` under `fault`, with every step failing: each step where a file would be made or
/// opened for writing answers an error before anything is done, as a system that gives no new
/// file would, while the removal of a file would still work; where no descriptor is given the
/// reading of a marker fails too. The steps it came to.
fn exhausted<T>(fault: Fault, f: impl FnOnce() -> T) -> (T, Vec<&'static str>) {
    EXHAUSTED.with(|exhausted| *exhausted.borrow_mut() = Some(fault));
    let ended = steps_of(None, f);
    EXHAUSTED.with(|exhausted| *exhausted.borrow_mut() = None);
    ended
}

/// A scratch directory, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("heartwood-anchor-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a scratch directory");
        Dir(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CHAIN: u64 = 7;
const GENESIS: [u8; 32] = [0x11; 32];

fn record(height: u32) -> AnchorRecord {
    AnchorRecord {
        chain_id: CHAIN,
        genesis_hash: GENESIS,
        height,
        block_id: BlockId::from_bytes([u8::try_from(height % 251).expect("a byte"); 32]),
    }
}

fn refusal(path: &Path) -> String {
    read(path, CHAIN, &GENESIS)
        .expect_err("a refusal")
        .to_string()
}

#[test]
fn the_file_is_written_with_sorted_members_no_spaces_and_one_newline() {
    let dir = Dir::new("text");
    let anchor = AnchorRecord {
        chain_id: CHAIN,
        genesis_hash: GENESIS,
        height: 12,
        block_id: BlockId::from_bytes([0xab; 32]),
    };
    write(&dir.file(), &anchor).expect("written");
    let text = fs::read_to_string(dir.file()).expect("the file");
    assert_eq!(
        text,
        format!(
            "{{\"blockId\":\"{}\",\"chainId\":7,\"format\":\"heartwood-finality-anchor/1\",\"genesisHash\":\"{}\",\"height\":12}}\n",
            "ab".repeat(32),
            "11".repeat(32)
        )
    );
}

#[cfg(unix)]
#[test]
fn the_file_is_written_for_its_user_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("mode");
    write(&dir.file(), &record(5)).expect("written");
    let mode = fs::metadata(dir.file())
        .expect("the file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_written_file_reads_back_as_the_same_record() {
    let dir = Dir::new("back");
    for height in [1, 2, 240, u32::MAX] {
        write(&dir.file(), &record(height)).expect("written");
        assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(height))));
    }
}

#[test]
fn a_missing_file_is_the_genesis_anchor() {
    let dir = Dir::new("missing");
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(None));
}

#[test]
fn a_file_written_for_another_chain_is_refused_naming_the_file() {
    let dir = Dir::new("chain");
    let other = AnchorRecord {
        chain_id: CHAIN + 1,
        ..record(9)
    };
    write(&dir.file(), &other).expect("written");
    let text = refusal(&dir.file());
    assert!(
        text.starts_with(&dir.file().display().to_string()),
        "{text}"
    );
    assert!(
        text.contains("chain id 8, not of this network's 7"),
        "{text}"
    );
}

#[test]
fn a_file_written_for_another_genesis_is_refused_naming_the_file() {
    let dir = Dir::new("genesis");
    let other = AnchorRecord {
        genesis_hash: [0x22; 32],
        ..record(9)
    };
    write(&dir.file(), &other).expect("written");
    let text = refusal(&dir.file());
    assert!(
        text.starts_with(&dir.file().display().to_string()),
        "{text}"
    );
    assert!(text.contains(&"22".repeat(32)), "{text}");
}

#[cfg(unix)]
#[test]
fn a_file_with_group_or_other_access_is_refused_naming_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("access");
    write(&dir.file(), &record(9)).expect("written");
    for mode in [0o640, 0o604, 0o660, 0o644] {
        fs::set_permissions(dir.file(), fs::Permissions::from_mode(mode)).expect("a mode");
        let text = refusal(&dir.file());
        assert!(
            text.starts_with(&dir.file().display().to_string()),
            "{text}"
        );
        assert!(text.contains("group or others"), "{text}");
    }
    fs::set_permissions(dir.file(), fs::Permissions::from_mode(0o400)).expect("a mode");
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(9))));
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_in_place_of_the_file_is_refused() {
    let dir = Dir::new("link");
    let target = dir.0.join("elsewhere.json");
    write(&target, &record(9)).expect("written");
    std::os::unix::fs::symlink(&target, dir.file()).expect("a link");
    let text = refusal(&dir.file());
    assert!(text.contains("symbolic link"), "{text}");
}

#[test]
fn a_directory_in_place_of_the_file_is_refused() {
    let dir = Dir::new("directory");
    fs::create_dir(dir.file()).expect("a directory");
    let text = refusal(&dir.file());
    assert!(
        text.starts_with(&dir.file().display().to_string()),
        "{text}"
    );
    assert!(text.contains("not a regular file"), "{text}");
}

#[test]
fn a_crash_at_each_step_of_the_write_leaves_the_old_file_or_the_new_one() {
    let dir = Dir::new("crash");
    let (old, new) = (record(10), record(20));
    let ((), steps) = steps_of(None, || write(&dir.file(), &old).expect("written"));
    assert_eq!(
        steps,
        [
            "started",
            "written",
            "synced",
            "renamed",
            "directory synced"
        ]
    );
    for kill in 1..=steps.len() {
        write(&dir.file(), &old).expect("the old file");
        let (result, _) = steps_of(Some(kill), || write(&dir.file(), &new));
        assert!(result.is_err(), "step {kill}");
        let found = read(&dir.file(), CHAIN, &GENESIS).expect("a file that reads");
        let expected = if kill >= 4 { new } else { old };
        assert_eq!(found, Some(expected), "step {kill}");
    }
}

#[test]
fn a_leftover_temporary_file_is_not_read() {
    let dir = Dir::new("leftover");
    write(&dir.file(), &record(10)).expect("written");
    // A write stopped after its sync leaves the new text in the temporary file only.
    let (result, _) = steps_of(Some(3), || write(&dir.file(), &record(20)));
    assert!(result.is_err());
    assert!(temporary(&dir.file()).is_file());
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(10))));
    // The next write goes through the same temporary path.
    write(&dir.file(), &record(30)).expect("written");
    assert!(!temporary(&dir.file()).exists());
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(30))));
}

/// The durable write of a file that many threads write at once, as the relay's keeper does: every
/// write goes through, none of them touches the temporary file of another, and what is left is
/// one whole file and no temporary file.
#[test]
fn many_threads_writing_one_file_all_succeed_and_leave_one_whole_file() {
    const THREADS: u8 = 8;
    const WRITES: usize = 150;
    let dir = Dir::new("threads");
    let path = dir.file();
    let failed = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (path, failed) = (&path, &failed);
            scope.spawn(move || {
                for _ in 0..WRITES {
                    let text = vec![b'a' + thread; 8 * 1024];
                    if super::write_bytes(path, &text).is_err() {
                        failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(failed.into_inner(), 0, "writes that failed");
    let found = fs::read(&path).expect("the file");
    assert_eq!(found.len(), 8 * 1024);
    assert!(found.iter().all(|byte| *byte == found[0]), "a whole file");
    assert_eq!(entries(&dir.0), [FILE_NAME]);
}

#[test]
fn the_file_is_never_lowered() {
    use super::Writer;
    let dir = Dir::new("lowered");
    write(&dir.file(), &record(20)).expect("written");
    let held = read(&dir.file(), CHAIN, &GENESIS).expect("a file");
    let store = Settings::in_data_dir(&dir.0).path;
    let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), held.as_ref());
    for height in [1, 10, 19, 20] {
        assert_eq!(writer.advance(height, record(height).block_id), Ok(()));
        assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(20))));
    }
    assert_eq!(writer.advance(21, record(21).block_id), Ok(()));
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(21))));
    assert_eq!(writer.written(), 21);
}

#[test]
fn a_failed_write_is_tried_again_at_the_next_round_start() {
    use super::Writer;
    let dir = Dir::new("retry");
    // The data directory is not there yet: the write fails, and the height stays unwritten.
    // The store's directory is there, so the second marker is made and the writer goes on.
    let file = dir.0.join("data").join(FILE_NAME);
    let store = dir.0.join("store").join("blockchain.db");
    fs::create_dir(dir.0.join("store")).expect("the store's directory");
    let mut writer = Writer::new(file.clone(), &store, (CHAIN, GENESIS), None);
    assert_eq!(writer.advance(12, record(12).block_id), Ok(()));
    assert_eq!(writer.written(), 1);
    assert_eq!(read(&file, CHAIN, &GENESIS), Ok(None));
    let second = super::owed_beside(&store);
    assert_eq!(owed_at(&second).expect("a place"), Some(Owed::Height(12)));
    fs::create_dir(dir.0.join("data")).expect("the data directory");
    assert_eq!(writer.advance(12, record(12).block_id), Ok(()));
    assert_eq!(writer.written(), 12);
    assert_eq!(read(&file, CHAIN, &GENESIS), Ok(Some(record(12))));
    assert_eq!(owed_at(&second).expect("a place"), None);
}

/// Neither the data directory nor the store's directory is there: the file is not written and no
/// marker can be made, so the height is recorded nowhere, and the writer's answer is the error
/// that names the height, the file and both markers, each with the system's error.
#[test]
fn a_write_that_fails_with_no_marker_made_is_the_error_naming_the_three_paths() {
    use super::Writer;
    let dir = Dir::new("unrecorded");
    let data = dir.0.join("data");
    let file = data.join(FILE_NAME);
    let store = Settings::in_data_dir(&data).path;
    let mut writer = Writer::new(file.clone(), &store, (CHAIN, GENESIS), None);
    let missing = fs::metadata(&data).expect_err("no directory").to_string();
    let markers = [super::owed_beside(&file), super::owed_beside(&store)];
    assert_eq!(
        writer.advance(12, record(12).block_id),
        Err(Unrecorded {
            height: 12,
            path: file.clone(),
            reason: missing.clone(),
            markers: (markers.iter())
                .map(|marker| format!("{} ({missing})", marker.display()))
                .collect(),
        })
    );
    assert_eq!(writer.written(), 1);
    let text = writer
        .advance(12, record(12).block_id)
        .expect_err("recorded nowhere")
        .to_string();
    for path in [&file, &markers[0], &markers[1]] {
        assert!(text.contains(&path.display().to_string()), "{text}");
    }
}

/// The file is written before a marker that holds a height goes. The markers hold the owed
/// height after a failed write; a second write that fails at its first step finds them holding
/// it at that step, and a write that succeeds finds them holding it at each of its steps and
/// removes them only after its last.
#[test]
fn a_marker_with_a_height_is_there_at_every_step_of_the_write_that_removes_it() {
    use super::Writer;
    for index in 0..2 {
        let dir = Dir::new(&format!("order-{index}"));
        let store = Settings::in_data_dir(&dir.0).path;
        fs::create_dir_all(store.parent().expect("a directory")).expect("the store's directory");
        let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
        let marker = markers.get(index).expect("a marker");
        let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
        let (first, _) = steps_of(Some(1), || writer.advance(8, record(8).block_id));
        assert_eq!(first, Ok(()));
        for kill in [Some(1), None] {
            assert_eq!(owed_at(marker).expect("a place"), Some(Owed::Height(8)));
            WATCHED.with(|watched| *watched.borrow_mut() = Some((marker.clone(), Vec::new())));
            let (ended, passed) = steps_of(kill, || writer.advance(8, record(8).block_id));
            let seen = WATCHED.with(|watched| watched.borrow_mut().take());
            assert_eq!(ended, Ok(()));
            assert_eq!(passed.len(), kill.unwrap_or(5));
            let seen = seen.expect("the marker was watched").1;
            assert_eq!(seen, vec![Some(Owed::Height(8)); passed.len()], "{kill:?}");
        }
        assert_eq!(writer.written(), 8);
        assert_eq!(owed_at(marker).expect("a place"), None);
    }
}

/// A marker is never removed before its replacement exists. Both markers hold a first height
/// after a failed write; then the system gives no new file, in directories where a removal
/// would still work: the write of a higher height can make neither the file nor a temporary
/// file of a marker. Both markers are left as they are, the same files with the first height,
/// and count as not made: the higher height is recorded nowhere, which is the error naming the
/// three paths, while the markers that are still there keep the operator's rollback refused
/// and still give a start the first height. Once files can be made again the same write goes
/// through and removes them. With no marker there at all, the same fault leaves none.
#[cfg(unix)]
#[test]
fn a_marker_that_cannot_be_replaced_is_left_as_it_is_and_counts_as_not_made() {
    use super::Writer;
    use std::os::unix::fs::MetadataExt;
    let dir = Dir::new("kept");
    let store = Settings::in_data_dir(&dir.0).path;
    fs::create_dir_all(store.parent().expect("a directory")).expect("the store's directory");
    let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
    assert_eq!(markers, super::markers_in(&dir.0));
    let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
    let (first, _) = steps_of(Some(1), || writer.advance(8, record(8).block_id));
    assert_eq!(first, Ok(()));
    let inode = |path: &PathBuf| fs::metadata(path).expect("the marker").ino();
    let before = markers.each_ref().map(inode);

    let (ended, came_to) = exhausted(Fault::NoFile, || writer.advance(9, record(9).block_id));
    let stopped = STOPPED;
    assert_eq!(
        ended,
        Err(Unrecorded {
            height: 9,
            path: dir.file(),
            reason: stopped.to_owned(),
            markers: (markers.iter())
                .map(|marker| format!("{} ({stopped})", marker.display()))
                .collect(),
        })
    );
    // The file's write, then each marker's write: none was made, and nothing else was tried.
    assert_eq!(came_to, ["started", "started", "started"]);
    for marker in &markers {
        assert_eq!(owed_at(marker).expect("a place"), Some(Owed::Height(8)));
        assert_eq!(fs::read(marker).expect("the marker"), b"8\n");
    }
    assert_eq!(markers.each_ref().map(inode), before);
    assert_eq!(
        writer.owed().ok(),
        Some((Some((8, markers[0].as_path())), None))
    );
    assert_eq!(writer.written(), 1);
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(None));

    assert_eq!(writer.advance(9, record(9).block_id), Ok(()));
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(9))));
    for marker in &markers {
        assert_eq!(owed_at(marker).expect("a place"), None);
    }

    let (ended, came_to) = exhausted(Fault::NoFile, || writer.advance(10, record(10).block_id));
    assert_eq!(ended.expect_err("recorded nowhere").height, 10);
    assert_eq!(came_to, ["started", "started", "started"]);
    for marker in &markers {
        assert_eq!(owed_at(marker).expect("a place"), None);
    }
}

/// The write of a marker's replacement fails while everything else would work (the path of its
/// temporary file is taken; the marker itself may be written, and its directory takes files):
/// a marker that holds a lower height is left exactly as it is, the same file with that
/// height, and counts as not made; it is not emptied. With both markers so the higher height
/// is recorded nowhere, which is the error, and the writer's start still reads the lower
/// height from them. With one marker's path freed that one is raised and the writer goes on;
/// the other still holds the lower height.
#[cfg(unix)]
#[test]
fn a_marker_whose_replacement_cannot_be_written_keeps_its_height_and_counts_as_not_made() {
    use std::os::unix::fs::MetadataExt;
    let dir = Dir::new("literal");
    let (mut writer, markers) = owing_eight(&dir);
    let inode = |path: &PathBuf| fs::metadata(path).expect("the marker").ino();
    let before = markers.each_ref().map(inode);
    for path in [&dir.file(), &markers[0], &markers[1]] {
        fs::create_dir(temporary(path)).expect("the temporary path taken");
    }
    let ended = writer
        .advance(9, record(9).block_id)
        .expect_err("recorded nowhere");
    assert_eq!((ended.height, ended.markers.len()), (9, 2));
    for marker in &markers {
        assert_eq!(fs::read(marker).expect("the marker"), b"8\n");
    }
    assert_eq!(markers.each_ref().map(inode), before);
    assert_eq!(
        writer.owed().ok(),
        Some((Some((8, markers[0].as_path())), None))
    );

    fs::remove_dir(temporary(&markers[1])).expect("the temporary path freed");
    assert_eq!(writer.advance(9, record(9).block_id), Ok(()));
    assert_eq!(writer.written(), 1);
    assert_eq!(fs::read(&markers[0]).expect("the first marker"), b"8\n");
    assert_eq!(inode(&markers[0]), before[0]);
    assert_eq!(
        writer.owed().ok(),
        Some((Some((9, markers[1].as_path())), None))
    );
}

/// The names of the entries of the directory `dir`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = (fs::read_dir(dir).expect("the directory"))
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// A marker whose height cannot be written where there was none (the path of its temporary
/// file is taken) is not made: nothing is put in its place, not an empty file either. With the
/// file not written and neither marker made the height is recorded nowhere, which is the error
/// naming the three paths. Once the paths are free the same write goes through.
#[test]
fn a_marker_whose_height_cannot_be_written_where_there_was_none_is_not_made() {
    use super::Writer;
    let dir = Dir::new("without");
    let store = Settings::in_data_dir(&dir.0).path;
    let database = store.parent().expect("a directory").to_owned();
    fs::create_dir_all(&database).expect("the store's directory");
    let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
    let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
    for path in [&dir.file(), &markers[0], &markers[1]] {
        fs::create_dir(temporary(path)).expect("the temporary path taken");
    }
    let ended = writer
        .advance(8, record(8).block_id)
        .expect_err("recorded nowhere");
    assert_eq!((ended.height, ended.markers.len()), (8, 2));
    for (named, marker) in ended.markers.iter().zip(&markers) {
        assert!(named.starts_with(&marker.display().to_string()), "{named}");
    }
    assert_eq!(writer.owed().ok(), Some((None, None)));
    assert_eq!(
        entries(&dir.0),
        [
            "database",
            "finality-anchor.json.tmp",
            "finality-anchor.owed.tmp"
        ]
    );
    assert_eq!(entries(&database), ["finality-anchor.owed.tmp"]);
    for path in [&dir.file(), &markers[0], &markers[1]] {
        fs::remove_dir(temporary(path)).expect("the temporary path freed");
    }
    assert_eq!(writer.advance(8, record(8).block_id), Ok(()));
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(8))));
    assert_eq!(writer.owed().ok(), Some((None, None)));
}

/// A marker that is there and holds no height (an empty file, other text, a directory, a link:
/// left by an earlier build, or by hand) is owed with the height unknown: it does not record a
/// raised height, so it counts as not made and is left as it is, never written into. With both
/// markers so and the file not written the height is recorded nowhere, which is the error. With
/// one of them deleted by hand the other is still left, the one in its place is made with the
/// height and the writer goes on; a write of the file that succeeds removes that one and leaves
/// the one without a height.
#[cfg(unix)]
#[test]
fn a_marker_found_without_a_height_counts_as_not_made_and_is_left_as_it_is() {
    use super::Writer;
    use std::os::unix::fs::MetadataExt;
    // How each form is put at a marker's path.
    type Put = fn(&Path);
    let forms: [(&str, Put); 4] = [
        ("empty", |path| fs::write(path, b"").expect("an empty file")),
        ("text", |path| fs::write(path, b"eight\n").expect("a text")),
        ("directory", |path| {
            fs::create_dir(path).expect("a directory")
        }),
        ("link", |path| {
            std::os::unix::fs::symlink("elsewhere", path).expect("a link");
        }),
    ];
    for (name, put) in forms {
        let dir = Dir::new(&format!("found-{name}"));
        let store = Settings::in_data_dir(&dir.0).path;
        fs::create_dir_all(store.parent().expect("a directory")).expect("the store's directory");
        let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
        for marker in &markers {
            put(marker);
        }
        let held = markers
            .each_ref()
            .map(|marker| fs::symlink_metadata(marker).expect("there"));
        let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
        let (ended, came_to) = steps_of(Some(1), || writer.advance(9, record(9).block_id));
        assert_eq!(
            ended,
            Err(Unrecorded {
                height: 9,
                path: dir.file(),
                reason: STOPPED.to_owned(),
                markers: (markers.iter())
                    .map(|marker| format!("{} (it holds no height)", marker.display()))
                    .collect(),
            }),
            "{name}"
        );
        // The file's write alone came to a step: no marker's write was begun.
        assert_eq!(came_to, ["started"], "{name}");
        for (marker, held) in markers.iter().zip(&held) {
            let now = fs::symlink_metadata(marker).expect("still there");
            assert_eq!((now.ino(), now.len()), (held.ino(), held.len()), "{name}");
            assert_eq!(owed_at(marker).expect("a place"), Some(Owed::Unknown));
        }
        assert_eq!(
            writer.owed().ok(),
            Some((None, Some(markers[0].as_path()))),
            "{name}"
        );

        match fs::remove_dir(&markers[1]) {
            Ok(()) => {}
            Err(_) => fs::remove_file(&markers[1]).expect("deleted by hand"),
        }
        let (ended, _) = steps_of(Some(1), || writer.advance(9, record(9).block_id));
        assert_eq!(ended, Ok(()), "{name}");
        assert_eq!(fs::read(&markers[1]).expect("made"), b"9\n");
        assert_eq!(owed_at(&markers[0]).expect("a place"), Some(Owed::Unknown));
        assert_eq!(writer.advance(9, record(9).block_id), Ok(()));
        assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(9))));
        assert!(!markers[1].exists(), "{name}");
        let now = fs::symlink_metadata(&markers[0]).expect("left");
        assert_eq!(
            (now.ino(), now.len()),
            (held[0].ino(), held[0].len()),
            "{name}"
        );
    }
}

/// The name of the test below, as the test binary lists it.
#[cfg(target_os = "linux")]
const ON_A_FULL_DISK: &str = "finality_anchor::tests::on_a_full_disk_no_marker_is_made_and_a_raised_height_is_recorded_nowhere";

/// A full disk itself: the test binary runs the test below alone in a process of its own that
/// ignores the signal of a file grown past its limit, where that test sets its own file-size
/// limit to 0 (`prlimit`). Skipped, with the reason printed, where `prlimit` is not installed.
#[cfg(target_os = "linux")]
#[test]
fn on_a_full_disk_a_writer_with_or_without_markers_ends_and_leaves_no_empty_file() {
    let binary = std::env::current_exe().expect("the test binary");
    let ran = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; exec \"$@\"", "sh"])
        .arg(binary)
        .args(["--exact", ON_A_FULL_DISK, "--ignored", "--nocapture"])
        .arg("--test-threads=1")
        .output()
        .expect("the test binary runs");
    let mut text = String::from_utf8_lossy(&ran.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&ran.stderr));
    assert!(ran.status.success(), "{text}");
    if let Some(skipped) = text.lines().find(|line| line.starts_with("skipped:")) {
        println!("{skipped}");
        return;
    }
    for (_, told) in text
        .lines()
        .filter_map(|line| line.split_once("on a full disk"))
    {
        println!("on a full disk{told}");
    }
    assert!(text.contains("on a full disk, with no marker"), "{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
}

/// The soft file-size limit of this test's own process (`prlimit --pid`): read it, or set it.
#[cfg(target_os = "linux")]
fn file_size_limit(set: Option<&str>) -> Option<String> {
    let pid = std::process::id().to_string();
    let mut command = std::process::Command::new("prlimit");
    command.args(["--pid", &pid]);
    match set {
        Some(limit) => command.arg(format!("--fsize={limit}:")),
        None => command.args(["--fsize", "--raw", "--noheadings", "--output", "SOFT"]),
    };
    let ran = command.output().ok()?;
    assert!(ran.status.success(), "prlimit: {ran:?}");
    Some(String::from_utf8_lossy(&ran.stdout).trim().to_owned())
}

/// Run by the test above, in a process that ignores the signal of a file grown past its limit;
/// alone it is skipped unless that signal is ignored. A full disk (no data block, an inode
/// left) is the process's own file-size limit 0: a file can be made, no byte written to it.
/// With no marker there a write of 9 makes neither marker and leaves no file at all (not an
/// empty marker, not an empty temporary file): the height is recorded nowhere, which is the
/// error. With both markers at 8 neither is raised and both keep 8. With space back each write
/// goes through and removes the markers.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a process of its own, with SIGXFSZ ignored, by the test above"]
fn on_a_full_disk_no_marker_is_made_and_a_raised_height_is_recorded_nowhere() {
    use super::Writer;
    let ignored = fs::read_to_string("/proc/self/status").expect("the status");
    let mask = (ignored.lines())
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .expect("the ignored signals");
    // SIGXFSZ is signal 25.
    if mask & (1 << 24) == 0 {
        println!("skipped: SIGXFSZ is not ignored in this process");
        return;
    }
    let Some(before) = file_size_limit(None) else {
        println!("skipped: prlimit is not installed");
        return;
    };
    let full = |f: &mut dyn FnMut()| {
        file_size_limit(Some("0"));
        f();
        file_size_limit(Some(&before));
    };

    let dir = Dir::new("full-disk-none");
    let store = Settings::in_data_dir(&dir.0).path;
    let database = store.parent().expect("a directory").to_owned();
    fs::create_dir_all(&database).expect("the store's directory");
    let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
    let mut writer = Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
    let mut ended = None;
    full(&mut || ended = Some(writer.advance(9, record(9).block_id)));
    let ended = ended.expect("written").expect_err("recorded nowhere");
    println!("on a full disk, with no marker: {ended}");
    assert_eq!((ended.height, ended.markers.len()), (9, 2));
    assert!(ended.reason.contains("os error 27"), "{ended}");
    for named in &ended.markers {
        assert!(named.contains("os error 27"), "{named}");
    }
    assert_eq!(entries(&dir.0), ["database"]);
    assert!(entries(&database).is_empty());
    assert!(!markers[0].exists() && !markers[1].exists());
    assert_eq!(writer.owed().ok(), Some((None, None)));
    assert_eq!(writer.advance(9, record(9).block_id), Ok(()));
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(9))));
    assert_eq!(entries(&database), Vec::<String>::new());

    let dir = Dir::new("full-disk-eight");
    let (mut writer, markers) = owing_eight(&dir);
    let mut ended = None;
    full(&mut || ended = Some(writer.advance(9, record(9).block_id)));
    let ended = ended.expect("written").expect_err("recorded nowhere");
    println!("on a full disk, with markers at 8: {ended}");
    assert_eq!((ended.height, ended.markers.len()), (9, 2));
    for marker in &markers {
        assert_eq!(fs::read(marker).expect("the marker"), b"8\n");
    }
    assert_eq!(
        writer.owed().ok(),
        Some((Some((8, markers[0].as_path())), None))
    );
    assert_eq!(writer.advance(9, record(9).block_id), Ok(()));
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(Some(record(9))));
    assert!(!markers[0].exists() && !markers[1].exists());
}

/// A writer on the scratch directory `dir` whose two markers hold the height 8 after a write of
/// the file that failed: the writer and the markers.
fn owing_eight(dir: &Dir) -> (super::Writer, [PathBuf; 2]) {
    let store = Settings::in_data_dir(&dir.0).path;
    fs::create_dir_all(store.parent().expect("a directory")).expect("the store's directory");
    let markers = [super::owed_beside(&dir.file()), super::owed_beside(&store)];
    let mut writer = super::Writer::new(dir.file(), &store, (CHAIN, GENESIS), None);
    let (first, _) = steps_of(Some(1), || writer.advance(8, record(8).block_id));
    assert_eq!(first, Ok(()));
    for marker in &markers {
        assert_eq!(owed_at(marker).expect("a place"), Some(Owed::Height(8)));
    }
    (writer, markers)
}

/// Give each of `markers` the mode `mode`.
#[cfg(unix)]
fn modes(markers: &[PathBuf], mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    for marker in markers {
        fs::set_permissions(marker, fs::Permissions::from_mode(mode)).expect("a mode");
    }
}

/// A marker that is there and cannot be read is in a state that is not known: it is not taken
/// as a marker without a height. Both markers hold 8 and lose their read bit (the node's user
/// may still write them). The reader answers the error; a write of a higher height whose file
/// fails counts neither as made and never writes over one, so the height is recorded nowhere,
/// which is the error naming the three paths; the writer's start cannot read it either, which
/// is the error that stops a start. With one marker readable again that one is raised and the writer goes on, and the
/// other is left. A write of the file that succeeds leaves a marker that cannot be read. With
/// the modes put back both markers are the files they were, with the height 8.
#[cfg(unix)]
#[test]
fn a_marker_that_cannot_be_read_counts_as_not_made_and_is_left_as_it_is() {
    use std::os::unix::fs::MetadataExt;
    let dir = Dir::new("unread");
    let (mut writer, markers) = owing_eight(&dir);
    let inode = |path: &PathBuf| fs::metadata(path).expect("the marker").ino();
    let before = markers.each_ref().map(inode);
    modes(&markers, 0o200);
    if fs::File::open(&markers[0]).is_ok() {
        modes(&markers, 0o600);
        println!("skipped: file modes do not bind this process (it runs as root)");
        return;
    }
    let denied = owed_at(&markers[0]).expect_err("a marker that is not read");
    let (ended, came_to) = steps_of(Some(1), || writer.advance(9, record(9).block_id));
    let unknown = (writer.owed().err()).map(|(marker, _)| marker.to_owned());
    modes(&markers[..1], 0o600);
    let (one, _) = steps_of(Some(1), || writer.advance(9, record(9).block_id));
    let first = fs::read(&markers[0]).expect("the first marker");
    let written = writer.advance(9, record(9).block_id);
    let left = markers.each_ref().map(|marker| marker.exists());
    modes(&markers[1..], 0o600);

    assert_eq!(
        ended,
        Err(Unrecorded {
            height: 9,
            path: dir.file(),
            reason: STOPPED.to_owned(),
            markers: (markers.iter())
                .map(|marker| format!("{} ({denied})", marker.display()))
                .collect(),
        })
    );
    // The file's write alone came to a step: no marker's write was begun.
    assert_eq!(came_to, ["started"]);
    assert_eq!(unknown.as_ref(), Some(&markers[0]));
    assert_eq!(one, Ok(()));
    assert_eq!(first, b"9\n");
    // The write that succeeded removed the first marker, whose height the file holds, and left
    // the one it could not read: the same file, with the height 8.
    assert_eq!(written, Ok(()));
    assert_eq!(left, [false, true]);
    assert_eq!(fs::read(&markers[1]).expect("the second marker"), b"8\n");
    assert_eq!(inode(&markers[1]), before[1]);
}

/// A regular file whose open works and whose read then fails is not known, a height included:
/// the reader answers the error, never a file that holds no height. The file is the process's
/// own memory, `/proc/self/mem`, a regular file whose read at its start fails with an
/// input/output error (no page is mapped there). Skipped, with the reason printed, where it
/// cannot be opened.
#[cfg(target_os = "linux")]
#[test]
fn a_marker_whose_read_fails_after_its_open_is_the_error() {
    let path = Path::new("/proc/self/mem");
    if let Err(error) = fs::File::open(path) {
        println!("skipped: {} cannot be opened: {error}", path.display());
        return;
    }
    assert!(fs::symlink_metadata(path).expect("its place").is_file());
    let read = owed_at(path).map_err(|error| error.raw_os_error());
    assert_eq!(read, Err(Some(5)));
}

/// The same under the fault it stands for: the system gives no descriptor, so no file is
/// opened, a marker's included, while its place can still be looked at. The markers that hold 8
/// are not read, count as not made for 9 and are left as they are: no step of a marker's write
/// is come to, and the height is recorded nowhere.
#[cfg(unix)]
#[test]
fn without_a_descriptor_a_marker_is_not_read_and_counts_as_not_made() {
    use std::os::unix::fs::MetadataExt;
    let dir = Dir::new("no-descriptor");
    let (mut writer, markers) = owing_eight(&dir);
    let inode = |path: &PathBuf| fs::metadata(path).expect("the marker").ino();
    let before = markers.each_ref().map(inode);
    let (ended, came_to) = exhausted(Fault::NoDescriptor, || {
        let ended = writer.advance(9, record(9).block_id);
        (ended, writer.owed().is_err(), owed_at(&markers[0]).is_err())
    });
    assert_eq!(
        ended,
        (
            Err(Unrecorded {
                height: 9,
                path: dir.file(),
                reason: STOPPED.to_owned(),
                markers: (markers.iter())
                    .map(|marker| format!("{} ({NO_DESCRIPTOR})", marker.display()))
                    .collect(),
            }),
            true,
            true
        )
    );
    assert_eq!(came_to, ["started"]);
    for marker in &markers {
        assert_eq!(fs::read(marker).expect("the marker"), b"8\n");
    }
    assert_eq!(markers.each_ref().map(inode), before);
    assert_eq!(
        writer.owed().ok(),
        Some((Some((8, markers[0].as_path())), None))
    );
}

/// The name of the test below, as the test binary lists it.
#[cfg(target_os = "linux")]
const UNDER_A_LIMIT: &str = "finality_anchor::tests::under_a_descriptor_limit_a_marker_that_is_not_opened_counts_as_not_made";

/// The fault itself: the test binary runs the test below alone in a process of its own whose
/// descriptor limit is 256 (`prlimit`), where that test takes every descriptor left and then
/// writes. Skipped, with the reason printed, where `prlimit` is not installed.
#[cfg(target_os = "linux")]
#[test]
fn a_marker_that_is_not_opened_for_want_of_a_descriptor_counts_as_not_made() {
    let binary = std::env::current_exe().expect("the test binary");
    let ran = std::process::Command::new("prlimit")
        .arg("--nofile=256:256")
        .arg(binary)
        .args(["--exact", UNDER_A_LIMIT, "--ignored", "--nocapture"])
        .arg("--test-threads=1")
        .output();
    let Ok(ran) = ran else {
        println!("skipped: prlimit is not installed");
        return;
    };
    let mut text = String::from_utf8_lossy(&ran.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&ran.stderr));
    assert!(ran.status.success(), "{text}");
    let told = text
        .lines()
        .find(|line| line.contains("no descriptor is left"));
    println!("under the limit: {}", told.expect(&text));
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
}

/// Run by the test above under a descriptor limit; alone it is skipped unless the limit of its
/// process is low (below 4,096 descriptors). Both markers hold 8. The test opens `/dev/null`
/// until the system answers that the process has too many open files; a marker is then not
/// read, and a write of 9 can open neither the file's temporary file nor a marker: the height
/// is recorded nowhere, which is the error, and with the descriptors given back both markers
/// still hold 8.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a process of its own, under a descriptor limit, by the test above"]
fn under_a_descriptor_limit_a_marker_that_is_not_opened_counts_as_not_made() {
    let dir = Dir::new("descriptor-limit");
    let (mut writer, markers) = owing_eight(&dir);
    let mut held = Vec::new();
    let reached = loop {
        match fs::File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(error) => break error,
        }
        if held.len() >= 4_096 {
            println!("skipped: the descriptor limit of this process is not low");
            return;
        }
    };
    // EMFILE: the process has too many open files.
    assert_eq!(reached.raw_os_error(), Some(24), "{reached}");
    let looked = owed_at(&markers[0]);
    let ended = writer.advance(9, record(9).block_id);
    let unknown =
        (writer.owed()).map_err(|(marker, error)| (marker.to_owned(), error.raw_os_error()));
    drop(held);
    println!("no descriptor is left: a marker's read answers {looked:?}");
    assert_eq!(looked.map_err(|error| error.raw_os_error()), Err(Some(24)));
    let unrecorded = ended.expect_err("recorded nowhere");
    assert_eq!((unrecorded.height, unrecorded.markers.len()), (9, 2));
    assert_eq!(unknown, Err((markers[0].clone(), Some(24))));
    for marker in &markers {
        assert_eq!(fs::read(marker).expect("the marker"), b"8\n");
    }
    assert_eq!(writer.written(), 1);
    assert_eq!(read(&dir.file(), CHAIN, &GENESIS), Ok(None));
    assert_eq!(
        writer.owed().ok(),
        Some((Some((8, markers[0].as_path())), None))
    );
}
