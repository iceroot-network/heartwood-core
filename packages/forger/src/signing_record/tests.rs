//! The test seams of the record's writes: every step of a write is counted and can be made to fail,
//! as a process killed there would stop, and the paths synced are noted in order.

use std::cell::RefCell;
use std::fs::File;
use std::path::{Path, PathBuf};

thread_local! {
    /// The steps passed so far, and the step (counted from 1) where the record is stopped.
    static STEPS: RefCell<(Vec<&'static str>, Option<usize>)> = const { RefCell::new((Vec::new(), None)) };
    /// The paths synced so far, in order.
    static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// The test seam behind [`super::sync`]: syncs `file`, notes its `path`, then passes the step
/// `name`, so a sync left out is a step left out.
pub(super) fn sync(file: &File, path: &Path, name: &'static str) -> std::io::Result<()> {
    file.sync_all()?;
    SYNCED.with(|synced| synced.borrow_mut().push(path.to_owned()));
    step(name)
}

/// Run `f`; the paths it synced, in order.
pub(crate) fn synced_by<T>(f: impl FnOnce() -> T) -> (T, Vec<PathBuf>) {
    SYNCED.with(|synced| synced.borrow_mut().clear());
    let result = f();
    (
        result,
        SYNCED.with(|synced| std::mem::take(&mut *synced.borrow_mut())),
    )
}

/// The test seam behind [`super::step`]: records the step and fails at the chosen one, as a
/// process killed there would stop.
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

/// Run `f` with the record stopped at step `kill` (none with `None`); the steps it passed.
pub(crate) fn steps_of<T>(kill: Option<usize>, f: impl FnOnce() -> T) -> (T, Vec<&'static str>) {
    STEPS.with(|steps| *steps.borrow_mut() = (Vec::new(), kill));
    let result = f();
    let passed = STEPS.with(|steps| std::mem::take(&mut steps.borrow_mut().0));
    STEPS.with(|steps| steps.borrow_mut().1 = None);
    (result, passed)
}
