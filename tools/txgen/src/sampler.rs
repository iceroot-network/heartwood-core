//! The memory sampler of the long runs (`memory-sampler`): once a block, the resident memory of every
//! node process and the disk its store holds, written as a file the judge reads.
//!
//! The processes are the ones the run recorded at its start: a file of lines
//! `name<TAB>pid[<TAB>store directory]` (a name such as `n2-forger`; blank lines and lines that begin
//! with `#` are ignored). The file is read again at every sample, so a process the run restarts shows
//! up under its new pid as soon as the run writes it. The resident memory is that of the process and of
//! every process under it (a supervisor's children), read from `/proc`; the store's disk is the bytes
//! allocated to the files under the store directory.
//!
//! The output is a text file, one row for each process and each sample, written and flushed as it is
//! made so that a run that ends badly leaves what it had:
//!
//! ```text
//! # memory-sampler/1
//! # height<TAB>name<TAB>pid<TAB>rss_bytes<TAB>store_bytes
//! 54<TAB>n1-relay<TAB>4242<TAB>104857600<TAB>52428800
//! 54<TAB>n2-forger<TAB>4243<TAB>-<TAB>-
//! ```
//!
//! A `-` is a figure that was not there: the process was not running (a restart in progress), or the
//! row names no store. [`read_series`] reads the memory of each process as the judge takes it: by
//! name, a list of (height, bytes), the rows with no memory left out.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::{Error, Result, fail};

/// The first line of the file.
pub const HEADER: &str = "# memory-sampler/1";

/// What the second line says the columns are.
pub const COLUMNS: &str = "# height\tname\tpid\trss_bytes\tstore_bytes";

/// A process the run recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its name, such as `n2-forger`.
    pub name: String,
    /// Its process id.
    pub pid: u32,
    /// The directory of its store, when the name has one.
    pub store: Option<PathBuf>,
}

/// The processes of a recorded file's text.
pub fn read_targets(text: &str) -> Result<Vec<Target>> {
    let mut out: Vec<Target> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let (name, pid, store) = match fields.as_slice() {
            [name, pid] => (*name, *pid, None),
            [name, pid, store] => (*name, *pid, Some(*store)),
            _ => {
                return Err(Error(format!(
                    "line {}: name, pid and optionally a store directory, separated by tabs",
                    number + 1
                )));
            }
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(Error(format!("line {}: a name has no spaces", number + 1)));
        }
        if out.iter().any(|t| t.name == name) {
            return Err(Error(format!(
                "line {}: {name} is listed twice",
                number + 1
            )));
        }
        out.push(Target {
            name: name.to_owned(),
            pid: pid
                .parse()
                .map_err(fail(&format!("line {}: the pid", number + 1)))?,
            store: store.filter(|s| !s.is_empty()).map(PathBuf::from),
        });
    }
    Ok(out)
}

/// The text after `key` at the start of a line of `text`, as a number of kibibytes.
fn kib(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find_map(|line| line.strip_prefix(key))?;
    line.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

/// The parent of process `pid` by its `stat` file in `proc`.
fn parent_of(proc: &Path, pid: u32) -> Option<u32> {
    let text = fs::read_to_string(proc.join(pid.to_string()).join("stat")).ok()?;
    // The command name comes first, in parentheses, and may hold spaces and parentheses.
    let rest = text.get(text.rfind(") ")?.checked_add(2)?..)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// The resident memory in bytes of process `pid` and of every process under it, read from the `/proc`
/// tree at `proc`; `None` when `pid` is not there.
pub fn tree_rss(proc: &Path, pid: u32) -> Option<u64> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut present = false;
    for entry in fs::read_dir(proc).ok()?.flatten() {
        let name = entry.file_name();
        let Some(other) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if let Some(parent) = parent_of(proc, other) {
            children.entry(parent).or_default().push(other);
            present |= other == pid;
        }
    }
    if !present {
        return None;
    }
    let mut seen = vec![pid];
    let mut next = vec![pid];
    while let Some(parent) = next.pop() {
        for child in children.get(&parent).into_iter().flatten() {
            if !seen.contains(child) {
                seen.push(*child);
                next.push(*child);
            }
        }
    }
    let mut total: u64 = 0;
    for member in seen {
        let status = fs::read_to_string(proc.join(member.to_string()).join("status")).ok();
        total = total.saturating_add(status.and_then(|s| kib(&s, "VmRSS:")).unwrap_or(0));
    }
    Some(total)
}

/// The bytes allocated to the files under `dir` (a file's blocks of 512 bytes, as `du` counts), 0 for
/// a directory that is not there.
pub fn dir_bytes(dir: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.blocks().saturating_mul(512));
            }
        }
    }
    total
}

/// One row of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The tip the sample was taken at.
    pub height: u32,
    /// The process's name.
    pub name: String,
    /// The pid sampled.
    pub pid: u32,
    /// Its resident memory, `None` when it was not running.
    pub rss: Option<u64>,
    /// The disk its store holds, `None` when the name has no store.
    pub store: Option<u64>,
}

impl Row {
    /// The row as a line of the file.
    pub fn line(&self) -> String {
        let figure = |n: Option<u64>| n.map_or("-".to_owned(), |n| n.to_string());
        format!(
            "{}\t{}\t{}\t{}\t{}",
            self.height,
            self.name,
            self.pid,
            figure(self.rss),
            figure(self.store)
        )
    }

    /// The row of a line of the file.
    pub fn parse(line: &str) -> Result<Row> {
        let fields: Vec<&str> = line.split('\t').collect();
        let [height, name, pid, rss, store] = fields.as_slice() else {
            return Err(Error(format!("{line:?} is not a row of five columns")));
        };
        let figure = |text: &str| -> Result<Option<u64>> {
            match text {
                "-" => Ok(None),
                other => other.parse().map(Some).map_err(fail("a figure")),
            }
        };
        Ok(Row {
            height: height.parse().map_err(fail("the height"))?,
            name: (*name).to_owned(),
            pid: pid.parse().map_err(fail("the pid"))?,
            rss: figure(rss)?,
            store: figure(store)?,
        })
    }
}

/// One sample of every target at `height`, memory read from the `/proc` tree at `proc`.
pub fn sample(proc: &Path, targets: &[Target], height: u32) -> Vec<Row> {
    targets
        .iter()
        .map(|target| Row {
            height,
            name: target.name.clone(),
            pid: target.pid,
            rss: tree_rss(proc, target.pid),
            store: target.store.as_deref().map(dir_bytes),
        })
        .collect()
}

/// The text a file starts with.
pub fn preamble() -> String {
    format!("{HEADER}\n{COLUMNS}\n")
}

/// The rows of a file's text, comments left out.
pub fn read_rows(text: &str) -> Result<Vec<Row>> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(Row::parse)
        .collect()
}

/// The memory of each process as the judge takes it: by name, (height, bytes) in file order, the rows
/// with no memory left out.
pub fn read_series(text: &str) -> Result<BTreeMap<String, Vec<(u32, u64)>>> {
    let mut out: BTreeMap<String, Vec<(u32, u64)>> = BTreeMap::new();
    for row in read_rows(text)? {
        if let Some(rss) = row.rss {
            out.entry(row.name).or_default().push((row.height, rss));
        }
    }
    Ok(out)
}

/// The last store size of each name that has one: (height, bytes).
pub fn last_store(text: &str) -> Result<BTreeMap<String, (u32, u64)>> {
    let mut out = BTreeMap::new();
    for row in read_rows(text)? {
        if let Some(store) = row.store {
            out.insert(row.name, (row.height, store));
        }
    }
    Ok(out)
}
