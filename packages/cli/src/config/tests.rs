//! The key files' writer: a stop at any step of a write leaves the file as it was or as it is to
//! be, and a rename that is not yet durable is reported.

use std::cell::{Cell, RefCell};

use super::*;

thread_local! {
    /// The steps passed so far, and the step (counted from 1) where the write is stopped.
    static STEPS: RefCell<(Vec<&'static str>, Option<usize>)> = const { RefCell::new((Vec::new(), None)) };
    pub(super) static TEMP_SEED: Cell<Option<u64>> = const { Cell::new(None) };
}

/// The test seam behind [`super::step`]: records the step and fails at the chosen one, as a process
/// killed there would stop.
pub(super) fn step(name: &'static str) -> std::io::Result<()> {
    STEPS.with(|steps| {
        let mut steps = steps.borrow_mut();
        steps.0.push(name);
        match steps.1 == Some(steps.0.len()) {
            true => Err(std::io::Error::other("stopped by the crash test")),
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

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "heartwood-key-file-unit-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn write_atomic_leaves_a_taken_temporary_name_alone() {
    let dir = dir("temporary-name");
    let path = dir.join("config.json");
    let reserved = dir.join(format!(".config.json.{}.tmp", std::process::id()));
    File::create_new(&reserved).unwrap();

    write_atomic(&path, b"configuration\n", 0o644).unwrap();
    assert!(reserved.is_file());
    assert_eq!(fs::read(&path).unwrap(), b"configuration\n");
}

#[test]
fn both_writers_retry_when_the_first_temporary_name_is_taken() {
    let dir = dir("temporary-retry");
    let seed = 7;
    let reserved = dir.join(format!(".{}.{seed:016x}.0.tmp", std::process::id()));
    File::create_new(&reserved).unwrap();
    let config = dir.join("config.json");
    let key = dir.join("keys.json");

    TEMP_SEED.set(Some(seed));
    write_atomic(&config, b"configuration\n", 0o644).unwrap();
    TEMP_SEED.set(Some(seed));
    write_key_file(&key, b"keys\n", false).unwrap();

    assert!(reserved.is_file());
    assert_eq!(fs::read(&config).unwrap(), b"configuration\n");
    assert_eq!(fs::read(&key).unwrap(), b"keys\n");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
}

#[test]
fn a_write_passes_its_steps_in_order() {
    let dir = dir("steps");
    let file = dir.join("keys.json");
    let (written, steps) = steps_of(None, || write_key_file(&file, b"new", false));
    written.unwrap();
    assert_eq!(steps, ["created", "written", "synced", "installed"]);
    let (written, steps) = steps_of(None, || write_key_file(&file, b"newer", true));
    written.unwrap();
    assert_eq!(steps, ["created", "written", "synced", "installed"]);
    assert_eq!(fs::read(&file).unwrap(), b"newer");
}

#[test]
fn a_stop_at_any_step_leaves_the_old_file_or_the_whole_new_one_and_no_other_file_of_the_name() {
    for replace in [true, false] {
        for kill in 1..=4 {
            let dir = dir("crash");
            let file = dir.join("keys.json");
            if replace {
                fs::write(&file, b"old").unwrap();
            }
            let (written, steps) = steps_of(Some(kill), || write_key_file(&file, b"new", replace));
            assert!(written.is_err(), "stopped at {}", steps[kill - 1]);
            let found = fs::read(&file).ok();
            // Before the file is put in place: what was there, if anything. After: the new bytes.
            match kill {
                1..=3 => assert_eq!(
                    found.as_deref(),
                    replace.then_some(&b"old"[..]),
                    "{kill} {replace}"
                ),
                _ => assert_eq!(found.as_deref(), Some(&b"new"[..]), "{kill} {replace}"),
            }
            // Whatever was left beside it is a temporary file, never a part of the file itself.
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(name == "keys.json" || name.ends_with(".tmp"), "{name}");
            }
        }
    }
}

#[test]
fn a_file_put_in_place_without_replacing_is_the_first_writer_s_whole_file() {
    let dir = dir("first");
    let file = dir.join("keys.json");
    write_key_file(&file, b"first", false).unwrap();
    let error = write_key_file(&file, b"second", false).unwrap_err();
    assert!(matches!(error, ConfigError::Exists { .. }), "{error:?}");
    assert_eq!(fs::read(&file).unwrap(), b"first");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
}
