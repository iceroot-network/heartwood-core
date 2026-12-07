//! The log files: names, the midnight rotation, gzip, and the retention of 10 rotated files and
//! 100 MiB.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use flate2::read::GzDecoder;
use heartwood_kernel::ManualClock;
use heartwood_kernel::clock::Clock;
use heartwood_logger::LoggerOptions;
use heartwood_logger::rotation::{
    MAX_RETRIES, RETRY_MS, RotatingFile, current_name, history_name, prune, prune_noting,
    rotated_name,
};

const STEM: &str = "root-testnet-core";
/// 2026-01-01T23:59:59.000Z.
const LAST_SECOND: i64 = 1_767_311_999_000;

/// A fresh, empty directory under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "heartwood-logger-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gunzip(path: &Path) -> String {
    let mut text = String::new();
    GzDecoder::new(fs::File::open(path).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text
}

fn history(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(history_name(STEM)))
        .unwrap()
        .lines()
        .map(|line| {
            Path::new(line)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

#[test]
fn names() {
    assert_eq!(current_name(STEM), "root-testnet-core-current.log");
    assert_eq!(history_name(STEM), "root-testnet-core-current.log.txt");
    assert_eq!(
        rotated_name(STEM, "2026-01-02", 0),
        "root-testnet-core-2026-01-02.log.gz"
    );
    assert_eq!(
        rotated_name(STEM, "2026-01-02", 1),
        "root-testnet-core-2026-01-02.log.gz"
    );
    assert_eq!(
        rotated_name(STEM, "2026-01-02", 2),
        "root-testnet-core-2026-01-02.2.log.gz"
    );
    assert_eq!(
        rotated_name(STEM, "2026-01-02", 10),
        "root-testnet-core-2026-01-02.10.log.gz"
    );
}

#[test]
fn the_defaults_keep_10_files_of_100_mib() {
    let options = LoggerOptions::default();
    assert_eq!((options.max_files, options.max_bytes), (10, 104_857_600));
    // The live file is bounded too, by default at 25 MiB.
    assert_eq!(options.max_live_bytes, 26_214_400);
}

#[test]
fn the_first_write_after_midnight_rotates_into_a_gzip_file() {
    let dir = Scratch::new("midnight");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock.clone()).unwrap();
    file.write_all(b"before midnight\n").unwrap();
    clock.advance(999);
    file.write_all(b"still the first day\n").unwrap();
    assert!(!dir.join(rotated_name(STEM, "2026-01-02", 1)).exists());

    clock.advance(1);
    file.write_all(b"the second day\n").unwrap();
    let rotated = dir.join(rotated_name(STEM, "2026-01-02", 1));
    assert_eq!(gunzip(&rotated), "before midnight\nstill the first day\n");
    assert_eq!(
        fs::read_to_string(dir.join(current_name(STEM))).unwrap(),
        "the second day\n"
    );
    assert_eq!(history(&dir), [rotated_name(STEM, "2026-01-02", 1)]);

    // Another rotation on the same date takes the next index; the next day's midnight rotates
    // again.
    assert_eq!(
        file.rotate().unwrap(),
        dir.join(rotated_name(STEM, "2026-01-02", 2))
    );
    clock.advance(86_400_000);
    file.write_all(b"the third day\n").unwrap();
    assert_eq!(gunzip(&dir.join(rotated_name(STEM, "2026-01-03", 1))), "");
    assert_eq!(history(&dir).len(), 3);
}

#[test]
fn a_failed_rotation_keeps_the_lines_and_is_retried_after_a_delay() {
    let dir = Scratch::new("failed");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock.clone()).unwrap();
    file.write_all(b"the first day\n").unwrap();
    // Every rotated name of 2026-01-02 is taken, so the rotation at midnight fails.
    for index in 1..=999 {
        fs::write(dir.join(rotated_name(STEM, "2026-01-02", index)), "").unwrap();
    }
    clock.advance(1_000);
    file.write_all(b"after midnight\n").unwrap();
    // A free name does not bring the rotation back before the retry delay has passed.
    fs::remove_file(dir.join(rotated_name(STEM, "2026-01-02", 1))).unwrap();
    file.write_all(b"later\n").unwrap();
    assert!(!dir.join(rotated_name(STEM, "2026-01-02", 1)).exists());
    let text = fs::read_to_string(file.path()).unwrap();
    assert_eq!(
        text.lines()
            .filter(|l| l.contains("rotation failed"))
            .count(),
        1
    );
    assert!(text.contains("the first day\n") && text.contains("after midnight\nlater\n"));

    // After the delay the next write rotates.
    clock.advance(RETRY_MS);
    file.write_all(b"retried\n").unwrap();
    let archive = gunzip(&dir.join(rotated_name(STEM, "2026-01-02", 1)));
    assert!(archive.contains("the first day\n") && archive.contains("later\n"));
    assert_eq!(fs::read_to_string(file.path()).unwrap(), "retried\n");
    assert!(format!("{file:?}").starts_with("RotatingFile {"));
}

#[test]
fn retries_are_bounded_and_wait_for_the_next_midnight() {
    let dir = Scratch::new("bounded");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock.clone()).unwrap();
    for index in 1..=999 {
        fs::write(dir.join(rotated_name(STEM, "2026-01-02", index)), "").unwrap();
    }
    clock.advance(1_000);
    // The first attempt and MAX_RETRIES retries, each a delay apart, all fail.
    for _ in 0..=MAX_RETRIES {
        file.write_all(b"line\n").unwrap();
        clock.advance(RETRY_MS);
    }
    let failures = |file: &RotatingFile| {
        fs::read_to_string(file.path())
            .unwrap()
            .lines()
            .filter(|l| l.contains("rotation failed"))
            .count()
    };
    assert_eq!(failures(&file), (MAX_RETRIES + 1) as usize);
    // Then it gives up until midnight, even with a free name and the delay passed.
    fs::remove_file(dir.join(rotated_name(STEM, "2026-01-02", 1))).unwrap();
    clock.advance(RETRY_MS * 10);
    file.write_all(b"line\n").unwrap();
    assert_eq!(failures(&file), (MAX_RETRIES + 1) as usize);
    assert!(!dir.join(rotated_name(STEM, "2026-01-02", 1)).exists());
    clock.advance(86_400_000);
    file.write_all(b"next day\n").unwrap();
    assert!(dir.join(rotated_name(STEM, "2026-01-03", 1)).exists());
}

#[test]
fn the_live_file_rotates_when_it_reaches_the_size_limit() {
    let dir = Scratch::new("size");
    let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock)
        .unwrap()
        .max_live_bytes(1_000);
    let line = [b'x'; 99].iter().chain(b"\n").copied().collect::<Vec<u8>>();
    let mut longest = 0;
    for _ in 0..55 {
        file.write_all(&line).unwrap();
        longest = longest.max(fs::metadata(file.path()).unwrap().len());
    }
    // 5,500 bytes in all: the live file never passes the limit by more than one line.
    assert!(longest <= 1_000 + 100, "live file reached {longest} bytes");
    let rotated = history(&dir);
    assert!(rotated.len() >= 5, "{rotated:?}");
    let mut total = fs::metadata(file.path()).unwrap().len();
    for name in &rotated {
        total += gunzip(&dir.join(name)).len() as u64;
    }
    assert_eq!(total, 5_500, "no line is lost to a size rotation");
}

#[test]
fn a_node_that_never_rotates_keeps_its_live_file_bounded() {
    let dir = Scratch::new("full");
    let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock)
        .unwrap()
        .max_live_bytes(1_000);
    // No rotated name is free (the rotation fails as it does on a full volume).
    for index in 1..=999 {
        fs::write(dir.join(rotated_name(STEM, "2026-01-01", index)), "").unwrap();
    }
    let mut longest = 0;
    for _ in 0..200 {
        file.write_all(&[b'y'; 100]).unwrap();
        longest = longest.max(fs::metadata(file.path()).unwrap().len());
    }
    assert!(longest <= 2_000 + 400, "live file reached {longest} bytes");
    let text = fs::read_to_string(file.path()).unwrap();
    assert!(
        text.contains("rotation failed") || text.contains("discarded"),
        "{text}"
    );
}

#[test]
fn a_start_appends_and_does_not_rotate() {
    let dir = Scratch::new("restart");
    fs::write(dir.join(current_name(STEM)), "old\n").unwrap();
    let clock = Arc::new(ManualClock::new(LAST_SECOND + 86_400_000 * 3));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
    file.write_all(b"new\n").unwrap();
    assert_eq!(fs::read_to_string(file.path()).unwrap(), "old\nnew\n");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn a_removed_live_file_is_started_again() {
    let dir = Scratch::new("removed");
    let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
    file.write_all(b"one\n").unwrap();
    fs::remove_file(file.path()).unwrap();
    file.write_all(b"two\n").unwrap();
    assert_eq!(fs::read_to_string(file.path()).unwrap(), "two\n");
}

#[test]
fn at_most_10_rotated_files_are_kept() {
    let dir = Scratch::new("count");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
    let mut rotated = Vec::new();
    for index in 0..12 {
        file.write_all(format!("line {index}\n").as_bytes())
            .unwrap();
        rotated.push(file.rotate().unwrap());
    }
    // The two oldest go. The first name is free again by the last rotation, which takes it, as
    // the reference takes the first free index.
    let kept = history(&dir);
    let names: Vec<String> = (3..=11)
        .chain([1])
        .map(|index| rotated_name(STEM, "2026-01-01", index))
        .collect();
    assert_eq!(kept, names);
    assert!(!dir.join(rotated_name(STEM, "2026-01-01", 2)).exists());
    assert_eq!(rotated[11], dir.join(rotated_name(STEM, "2026-01-01", 1)));
    assert_eq!(gunzip(&rotated[11]), "line 11\n");
}

#[test]
fn rotation_prunes_archives_missing_from_the_history() {
    let dir = Scratch::new("unlisted");
    let orphans = [1, 2].map(|index| dir.join(rotated_name(STEM, "2025-12-31", index)));
    let unrelated = dir.join(rotated_name("another-role", "2025-12-31", 1));
    let directory = dir.join(rotated_name(STEM, "2025-12-30", 1));
    for path in orphans.iter().chain([&unrelated]) {
        fs::write(path, b"archived log").unwrap();
    }
    fs::create_dir(&directory).unwrap();
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 1, 0, clock).unwrap();
    let rotated = file.rotate().unwrap();

    let remaining = orphans
        .iter()
        .chain([&rotated])
        .filter(|path| path.exists())
        .count();
    assert_eq!(remaining, 1);
    assert_eq!(history(&dir).len(), 1);
    assert!(unrelated.is_file() && directory.is_dir());
}

#[test]
fn an_unreadable_history_is_rebuilt() {
    let dir = Scratch::new("unreadable");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 1, 0, clock).unwrap();
    file.rotate().unwrap();
    fs::write(dir.join(history_name(STEM)), [0xff]).unwrap();

    let rotated = file.rotate().unwrap();
    let archives = [1, 2].map(|index| dir.join(rotated_name(STEM, "2026-01-01", index)));
    assert!(archives.contains(&rotated));
    let kept: Vec<_> = archives
        .iter()
        .filter(|path| path.exists())
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(history(&dir), kept);
}

#[cfg(unix)]
#[test]
fn a_reader_of_history_keeps_its_snapshot_across_a_rotation() {
    let dir = Scratch::new("history-snapshot");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 2, 0, clock).unwrap();
    file.rotate().unwrap();
    let path = dir.join(history_name(STEM));
    let before = fs::read(&path).unwrap();
    let mut reader = fs::File::open(&path).unwrap();
    file.rotate().unwrap();

    let mut snapshot = Vec::new();
    reader.read_to_end(&mut snapshot).unwrap();
    assert_eq!(snapshot, before);
    assert_eq!(history(&dir).len(), 2);
}

#[test]
fn the_oldest_files_go_until_the_rest_fit_the_byte_limit() {
    let dir = Scratch::new("bytes");
    let files: Vec<PathBuf> = (1..=3)
        .map(|index| {
            let path = dir.join(rotated_name(STEM, "2026-01-01", index));
            fs::write(&path, vec![b'x'; 400]).unwrap();
            path
        })
        .collect();
    fs::write(
        dir.join(history_name(STEM)),
        format!(
            "{}\n{}\n{}\n",
            files[0].display(),
            dir.join("gone.log.gz").display(),
            files[1].display()
        ),
    )
    .unwrap();
    prune(&dir, STEM, &files[2], 10, 1_000).unwrap();
    assert!(!files[0].exists());
    assert!(files[1].exists() && files[2].exists());
    assert_eq!(
        history(&dir),
        [
            rotated_name(STEM, "2026-01-01", 2),
            rotated_name(STEM, "2026-01-01", 3)
        ]
    );

    // A limit of 0 is no limit.
    let fourth = dir.join(rotated_name(STEM, "2026-01-01", 4));
    fs::write(&fourth, vec![b'x'; 400]).unwrap();
    prune(&dir, STEM, &fourth, 0, 0).unwrap();
    assert_eq!(history(&dir).len(), 3);
}

#[test]
fn a_path_listed_twice_in_the_history_is_pruned_once() {
    let dir = Scratch::new("twice");
    let files: Vec<PathBuf> = (1..=3)
        .map(|index| {
            let path = dir.join(rotated_name(STEM, "2026-01-01", index));
            fs::write(&path, "x").unwrap();
            path
        })
        .collect();
    fs::write(
        dir.join(history_name(STEM)),
        format!(
            "{}\n{}\n{}\n",
            files[0].display(),
            files[1].display(),
            files[0].display()
        ),
    )
    .unwrap();
    // The newest file is listed again by the caller too.
    let removed = prune(&dir, STEM, &files[1], 1, 0).unwrap();
    assert_eq!(removed.len(), 2);
    assert_eq!(history(&dir).len(), 1);
    assert_eq!(files.iter().filter(|path| path.exists()).count(), 1);

    // Two listings of the same file leave it listed once.
    let dir = Scratch::new("twice-kept");
    let path = dir.join(rotated_name(STEM, "2026-01-01", 1));
    fs::write(&path, "x").unwrap();
    fs::write(
        dir.join(history_name(STEM)),
        format!("{}\n{}\n", path.display(), path.display()),
    )
    .unwrap();
    prune(&dir, STEM, &path, 10, 0).unwrap();
    assert_eq!(history(&dir), [rotated_name(STEM, "2026-01-01", 1)]);
}

#[cfg(unix)]
#[test]
fn a_failed_compression_leaves_no_partial_gzip_file() {
    let dir = Scratch::new("partial");
    let clock = Arc::new(ManualClock::new(LAST_SECOND));
    let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
    // A directory in place of the live file: opening it works, reading it fails.
    fs::remove_file(file.path()).unwrap();
    fs::create_dir(file.path()).unwrap();
    assert!(file.rotate().is_err());
    assert!(!dir.join(rotated_name(STEM, "2026-01-01", 1)).exists());
}

#[test]
fn pruning_removes_only_rotated_files_of_the_stem_in_the_log_directory() {
    let dir = Scratch::new("own");
    let outside = Scratch::new("outside");
    let rotated: Vec<PathBuf> = (1..=3)
        .map(|index| {
            let path = dir.join(rotated_name(STEM, "2026-01-01", index));
            fs::write(&path, "x").unwrap();
            path
        })
        .collect();
    // Files the history may not make the logger delete: a file of another directory (with and
    // without a rotated name), an unrelated file of this directory, and a link.
    let foreign = [
        outside.join(rotated_name(STEM, "2026-01-01", 1)),
        outside.join("precious.txt"),
        dir.join("precious.log.gz"),
    ];
    for path in &foreign {
        fs::write(path, "keep").unwrap();
    }
    let link = dir.join(rotated_name(STEM, "2025-12-31", 1));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&foreign[1], &link).unwrap();
    let mut text: Vec<String> = foreign.iter().map(|p| p.display().to_string()).collect();
    text.push(link.display().to_string());
    text.extend(rotated.iter().map(|p| p.display().to_string()));
    fs::write(dir.join(history_name(STEM)), text.join("\n") + "\n").unwrap();

    let removed = prune(&dir, STEM, &rotated[2], 1, 0).unwrap();
    assert_eq!(removed, rotated[..2]);
    for path in &foreign {
        assert!(path.exists(), "{} was removed", path.display());
    }
    assert_eq!(history(&dir), [rotated_name(STEM, "2026-01-01", 3)]);
}

#[test]
fn an_unreadable_history_entry_is_skipped_with_a_warning() {
    let dir = Scratch::new("unreadable");
    // A name that matches the pattern but is too long for the file system to look up.
    let long = dir.join(format!("{STEM}-2026-01-01.{}.log.gz", "9".repeat(300)));
    let first = dir.join(rotated_name(STEM, "2026-01-01", 1));
    let second = dir.join(rotated_name(STEM, "2026-01-01", 2));
    let third = dir.join(rotated_name(STEM, "2026-01-01", 3));
    for path in [&first, &second] {
        fs::write(path, "x").unwrap();
    }
    fs::write(
        dir.join(history_name(STEM)),
        format!("{}\n{}\n", long.display(), first.display()),
    )
    .unwrap();
    let (removed, warnings) = prune_noting(&dir, STEM, &second, 1, 0).unwrap();
    assert_eq!(removed, std::slice::from_ref(&first));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    // The next prune still enforces the caps: the history was rewritten.
    fs::write(&third, "x").unwrap();
    let removed = prune(&dir, STEM, &third, 1, 0).unwrap();
    assert_eq!(removed, [second]);
    assert_eq!(history(&dir), [rotated_name(STEM, "2026-01-01", 3)]);
}

#[cfg(unix)]
mod private {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn the_directory_and_the_files_are_private_to_the_account() {
        let base = Scratch::new("private");
        let dir = base.join("state").join("logs");
        let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
        let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
        file.write_all(b"a line\n").unwrap();
        let rotated = file.rotate().unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(dir.parent().unwrap()), 0o700);
        assert_eq!(mode(&file.path()), 0o600);
        assert_eq!(mode(&rotated), 0o600);
        assert_eq!(mode(&dir.join(history_name(STEM))), 0o600);
    }

    #[test]
    fn a_link_at_the_next_rotated_name_is_not_followed() {
        let dir = Scratch::new("link-archive");
        let elsewhere = Scratch::new("link-target");
        let target = elsewhere.join("victim");
        let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
        let mut file = RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).unwrap();
        file.write_all(b"a line\n").unwrap();
        symlink(&target, dir.join(rotated_name(STEM, "2026-01-01", 1))).unwrap();
        let rotated = file.rotate().unwrap();
        assert_eq!(rotated, dir.join(rotated_name(STEM, "2026-01-01", 2)));
        assert!(!target.exists(), "the link's target was created");
    }

    #[test]
    fn a_link_in_place_of_the_live_file_is_refused() {
        let dir = Scratch::new("link-live");
        let elsewhere = Scratch::new("link-live-target");
        let target = elsewhere.join("victim");
        fs::write(&target, "untouched\n").unwrap();
        symlink(&target, dir.join(current_name(STEM))).unwrap();
        let clock = Arc::new(ManualClock::new(LAST_SECOND - 10_000));
        assert!(RotatingFile::open(&dir, STEM, 10, 104_857_600, clock).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched\n");
    }
}
