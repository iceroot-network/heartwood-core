//! The resource figures of a run's nodes: for every node process, at fixed intervals through the
//! whole run, the resident memory, the open file descriptors, the threads, the CPU time and the
//! bytes written, read from `/proc/<pid>` of the process the node's pid file names
//! (`node<k>/data/run/<role>.pid`, role `relay`, `forger` or `core`). The `wire_leak` test cannot see
//! a leak in the real handlers of a real node; these series can.
//!
//! The series are `resources/node<k>-<role>.jsonl`, one line per sample:
//! `{"t", "node", "role", "pid", "rss", "fds", "fdTable", "threads", "cpuMs", "written"}`. The figures are
//! recorded and not judged: the specification gives no budget for the ID node, and a budget made
//! up here would be a limit chosen to pass. The record only fails when a node that ran has no
//! series, which means the sampler did not run.
//!
//! A node that holds a key makes itself not dumpable, and the kernel then closes `/proc/<pid>/fd` and
//! `/proc/<pid>/io` to any process that is not root. The harness is not, so for a node `fds` (the
//! descriptors counted) and `written` are `null`, the record says "not readable", and the reading
//! still holds what `status` and `stat` give: memory, threads, CPU, and `fdTable`, the size of the
//! process's descriptor table (`FDSize`, which grows in steps as the process opens more files). A
//! reading is never thrown away for a field the kernel refuses.
//!
//! The node's tasks (the async runtime's) are not visible from outside the process; the threads
//! are the figure that is. CPU time is read in clock ticks of 100 a second (the Linux user-space
//! tick). A megabyte is 1,000,000 bytes, as in the earlier resource report.
//!
//! BUILT, NOT RUN. The sampler reads files and starts nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};

use super::run::Res;

/// The seconds between two readings: ten.
pub const INTERVAL_MS: u64 = 10_000;
/// The processes of a node: its relay, its forger, or the one process of the combined role.
pub const ROLES: [&str; 3] = ["relay", "forger", "core"];
/// The CPU clock ticks in a second.
pub const TICKS_PER_SECOND: u64 = 100;
/// The fewest samples a node's series must hold for the sampler to count as having run.
pub const MIN_SAMPLES: usize = 3;
/// A megabyte, as the budgets of the earlier resource report count it.
pub const MB: u64 = 1_000_000;

/// One reading of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    /// The time, in unix milliseconds.
    pub t_ms: i64,
    /// The node.
    pub node: u32,
    /// The role (`relay`, `forger` or `core`).
    pub role: String,
    /// The process id.
    pub pid: u32,
    /// The resident memory, in bytes.
    pub rss: u64,
    /// The open file descriptors, `None` when `/proc` does not let the harness list them.
    pub fds: Option<u32>,
    /// The size of the process's descriptor table (`FDSize` of `status`), when `status` has it.
    pub fd_table: Option<u32>,
    /// The threads.
    pub threads: u32,
    /// The CPU time used since the process started, in milliseconds.
    pub cpu_ms: u64,
    /// The bytes written to storage since the process started, `None` when `/proc` does not say.
    pub written: Option<u64>,
}

impl Sample {
    fn to_json(&self) -> Value {
        json!({ "t": self.t_ms, "node": self.node, "role": self.role, "pid": self.pid, "rss": self.rss,
                "fds": self.fds, "fdTable": self.fd_table, "threads": self.threads, "cpuMs": self.cpu_ms, "written": self.written })
    }

    fn from_json(v: &Value) -> Option<Sample> {
        let n = |k: &str| v.get(k).and_then(Value::as_u64);
        Some(Sample {
            t_ms: v.get("t")?.as_i64()?,
            node: u32::try_from(n("node")?).ok()?,
            role: v.get("role")?.as_str()?.to_owned(),
            pid: u32::try_from(n("pid")?).ok()?,
            rss: n("rss")?,
            fds: n("fds").and_then(|n| u32::try_from(n).ok()),
            fd_table: n("fdTable").and_then(|n| u32::try_from(n).ok()),
            threads: u32::try_from(n("threads")?).ok()?,
            cpu_ms: n("cpuMs")?,
            written: n("written"),
        })
    }
}

/// The resident bytes and the thread count in the text of `/proc/<pid>/status` (`VmRSS` is in
/// kibibytes there).
pub fn parse_status(text: &str) -> Option<(u64, u32)> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|rest| rest.trim_start_matches(':').split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
    };
    Some((
        field("VmRSS")?.checked_mul(1024)?,
        u32::try_from(field("Threads")?).ok()?,
    ))
}

/// The size of the descriptor table in the text of `/proc/<pid>/status` (`FDSize`).
pub fn parse_fd_table(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|l| l.strip_prefix("FDSize:"))
        .and_then(|n| n.trim().parse().ok())
}

/// The CPU time (user plus system) in milliseconds in the text of `/proc/<pid>/stat`: fields 14
/// and 15, counted after the command name, which may hold spaces and parentheses itself.
pub fn parse_stat_cpu_ms(text: &str) -> Option<u64> {
    let after = text.get(text.rfind(')')? + 1..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After the name the fields start at the state, which is field 3: utime is field 14.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some((utime + stime) * 1_000 / TICKS_PER_SECOND)
}

/// The bytes written to storage in the text of `/proc/<pid>/io`.
pub fn parse_io_written(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("write_bytes:"))
        .and_then(|n| n.trim().parse().ok())
}

/// A `/proc` tree (or a stand-in under test).
#[derive(Debug, Clone)]
pub struct Procfs {
    /// The root, `/proc`.
    pub root: PathBuf,
}

impl Default for Procfs {
    fn default() -> Procfs {
        Procfs {
            root: PathBuf::from("/proc"),
        }
    }
}

/// What one attempt to read a process came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// The reading.
    Taken(Sample),
    /// The process is not there (its `/proc` entry is gone): it stopped, or is not started.
    Gone,
    /// The process is there and `/proc` does not give the harness the reading, with the reason.
    Unreadable(String),
}

impl Procfs {
    /// The reading of process `pid` at `t_ms`. The memory, threads and CPU come from `status` and
    /// `stat`, which any user may read; the descriptors and the bytes written come from
    /// `fd` and `io`, which the kernel closes to a process that is not dumpable, and are left
    /// out of the reading when they cannot be read.
    pub fn read(&self, node: u32, role: &str, pid: u32, t_ms: i64) -> Reading {
        let dir = self.root.join(pid.to_string());
        let text = |name: &str| match fs::read_to_string(dir.join(name)) {
            Ok(text) => Ok(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Reading::Gone),
            Err(e) => Err(Reading::Unreadable(format!(
                "{}: {e}",
                dir.join(name).display()
            ))),
        };
        let status = match text("status") {
            Ok(status) => status,
            Err(reading) => return reading,
        };
        let stat = match text("stat") {
            Ok(stat) => stat,
            Err(reading) => return reading,
        };
        let (Some((rss, threads)), Some(cpu_ms)) =
            (parse_status(&status), parse_stat_cpu_ms(&stat))
        else {
            return Reading::Unreadable(format!(
                "{}: no memory, threads or CPU time in it",
                dir.display()
            ));
        };
        Reading::Taken(Sample {
            t_ms,
            node,
            role: role.to_owned(),
            pid,
            rss,
            fds: fs::read_dir(dir.join("fd"))
                .ok()
                .and_then(|d| u32::try_from(d.count()).ok()),
            fd_table: parse_fd_table(&status),
            threads,
            cpu_ms,
            written: fs::read_to_string(dir.join("io"))
                .ok()
                .and_then(|t| parse_io_written(&t)),
        })
    }

    /// The reading of process `pid` at `t_ms`, `None` when the process is gone or unreadable.
    pub fn sample(&self, node: u32, role: &str, pid: u32, t_ms: i64) -> Option<Sample> {
        match self.read(node, role, pid, t_ms) {
            Reading::Taken(sample) => Some(sample),
            Reading::Gone | Reading::Unreadable(_) => None,
        }
    }
}

/// The pid file of `role` on node `node` of the devnet under `devnet_root`.
pub fn pid_file(devnet_root: &Path, node: u32, role: &str) -> PathBuf {
    devnet_root
        .join(format!("node{node}"))
        .join("data")
        .join("run")
        .join(format!("{role}.pid"))
}

/// The process id in a pid file, if there is one.
pub fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// One reading of every process of `nodes` that has a pid file and is alive, and a note for each
/// process that is alive and could not be read (`node k role: reason`).
pub fn sample_all_noting(
    procfs: &Procfs,
    devnet_root: &Path,
    nodes: &[u32],
    t_ms: i64,
) -> (Vec<Sample>, Vec<(u32, String)>) {
    let (mut out, mut notes) = (Vec::new(), Vec::new());
    for &node in nodes {
        for role in ROLES {
            let Some(pid) = read_pid(&pid_file(devnet_root, node, role)) else {
                continue;
            };
            match procfs.read(node, role, pid, t_ms) {
                Reading::Taken(sample) => out.push(sample),
                Reading::Gone => {}
                Reading::Unreadable(why) => notes.push((node, format!("{role}: {why}"))),
            }
        }
    }
    (out, notes)
}

/// One reading of every process of `nodes` that has a pid file and is alive.
pub fn sample_all(procfs: &Procfs, devnet_root: &Path, nodes: &[u32], t_ms: i64) -> Vec<Sample> {
    sample_all_noting(procfs, devnet_root, nodes, t_ms).0
}

/// The series file of one process.
pub fn series_path(dir: &Path, node: u32, role: &str) -> PathBuf {
    dir.join(format!("node{node}-{role}.jsonl"))
}

/// Append `samples` to their series under `dir`.
pub fn append(dir: &Path, samples: &[Sample]) -> Res<()> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for s in samples {
        let path = series_path(dir, s.node, &s.role);
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        writeln!(file, "{}", s.to_json()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Every series under `dir`, by node and role, in time order, of the readings taken at or after
/// `since_ms` (the run's start). An absent directory has none.
pub fn read_series(dir: &Path, since_ms: i64) -> Res<BTreeMap<(u32, String), Vec<Sample>>> {
    let mut out: BTreeMap<(u32, String), Vec<Sample>> = BTreeMap::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    paths.sort();
    for path in paths {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let value: Value =
                serde_json::from_str(line).map_err(|e| format!("{}: {e}", path.display()))?;
            let sample = Sample::from_json(&value)
                .ok_or_else(|| format!("{}: a sample is incomplete", path.display()))?;
            // A series left by an earlier run in the same directory is not this run's.
            if sample.t_ms >= since_ms {
                out.entry((sample.node, sample.role.clone()))
                    .or_default()
                    .push(sample);
            }
        }
    }
    for series in out.values_mut() {
        series.sort_by_key(|s| s.t_ms);
    }
    Ok(out)
}

/// A sampler on its own thread: a reading every [`INTERVAL_MS`] from the first call until stopped.
pub struct Sampler {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Res<usize>>>,
}

impl Sampler {
    /// Start sampling the processes of `nodes` under `devnet_root` into `out`. `now_ms` is the
    /// time the samples are stamped with.
    pub fn start(
        procfs: Procfs,
        devnet_root: PathBuf,
        nodes: Vec<u32>,
        out: PathBuf,
        interval_ms: u64,
        now_ms: fn() -> i64,
    ) -> Sampler {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || -> Res<usize> {
            let mut written = 0usize;
            // The nodes that gave a reading, and the first thing that stopped each other node.
            let mut read: BTreeSet<u32> = BTreeSet::new();
            let mut stuck: BTreeMap<u32, String> = BTreeMap::new();
            loop {
                let (samples, notes) = sample_all_noting(&procfs, &devnet_root, &nodes, now_ms());
                written += samples.len();
                read.extend(samples.iter().map(|s| s.node));
                for (node, note) in notes {
                    stuck.entry(node).or_insert(note);
                }
                append(&out, &samples)?;
                let mut left = interval_ms;
                while left > 0 && !flag.load(Ordering::Relaxed) {
                    let slice = left.min(250);
                    std::thread::sleep(Duration::from_millis(slice));
                    left -= slice;
                }
                if flag.load(Ordering::Relaxed) {
                    // One last reading, so that the series ends where the run does.
                    let (last, notes) = sample_all_noting(&procfs, &devnet_root, &nodes, now_ms());
                    written += last.len();
                    read.extend(last.iter().map(|s| s.node));
                    for (node, note) in notes {
                        stuck.entry(node).or_insert(note);
                    }
                    append(&out, &last)?;
                    // A node whose process was alive and never once readable is a sampler that
                    // did not work, and the run says why.
                    let silent: Vec<String> = stuck
                        .iter()
                        .filter(|(node, _)| !read.contains(node))
                        .map(|(node, note)| format!("node {node} {note}"))
                        .collect();
                    if !silent.is_empty() {
                        return Err(format!(
                            "no reading of a live process could be taken: {}",
                            silent.join("; ")
                        ));
                    }
                    return Ok(written);
                }
            }
        });
        Sampler {
            stop,
            handle: Some(handle),
        }
    }

    /// Stop sampling; the number of readings written.
    pub fn stop(mut self) -> Res<usize> {
        self.stop.store(true, Ordering::Relaxed);
        self.handle
            .take()
            .ok_or_else(|| "the sampler was already taken".to_owned())?
            .join()
            .map_err(|_| "the resource sampler panicked".to_owned())?
    }
}

impl Drop for Sampler {
    /// A sampler that is dropped, because the run ended on an error, stops reading.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A first, a highest and a last value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// The median of the first readings.
    pub start: u64,
    /// The highest reading.
    pub max: u64,
    /// The median of the last readings.
    pub end: u64,
}

fn median_of(values: &[u64]) -> u64 {
    let mut v = values.to_vec();
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}

fn range_of(values: &[u64]) -> Range {
    let k = values.len().min(3);
    Range {
        start: median_of(&values[..k]),
        max: values.iter().copied().max().unwrap_or(0),
        end: median_of(&values[values.len() - k..]),
    }
}

/// The range of a figure over the readings that have it, `None` when none does.
fn optional_range(series: &[Sample], f: fn(&Sample) -> Option<u32>) -> Option<Range> {
    let values: Vec<u64> = series.iter().filter_map(f).map(u64::from).collect();
    (!values.is_empty()).then(|| range_of(&values))
}

/// What one process's series shows.
#[derive(Debug, Clone, PartialEq)]
pub struct Figures {
    /// The readings.
    pub samples: usize,
    /// The seconds from the first reading to the last.
    pub span_s: u64,
    /// The resident memory, in bytes.
    pub rss: Range,
    /// The open descriptors; `None` when no reading could list them.
    pub fds: Option<Range>,
    /// The size of the descriptor table; `None` when no reading has it.
    pub fd_table: Option<Range>,
    /// The threads.
    pub threads: Range,
    /// The CPU time used over the series, in percent of one core: counted over the stretches in
    /// which the process id stayed the same, since the counter starts again with a new process.
    pub cpu_percent: f64,
    /// The bytes written, a new process's count added to the earlier ones'; `None` when no reading
    /// could say.
    pub written: Option<u64>,
    /// The process ids seen: more than one means the process was started again.
    pub pids: usize,
}

/// The figures of one series; `None` when it is empty.
pub fn figures(series: &[Sample]) -> Option<Figures> {
    let first = series.first()?;
    let last = series.last()?;
    let col = |f: fn(&Sample) -> u64| series.iter().map(f).collect::<Vec<_>>();
    let (mut cpu, mut time) = (0u64, 0i64);
    let mut written_by_pid: BTreeMap<u32, u64> = BTreeMap::new();
    for pair in series.windows(2) {
        if pair[0].pid == pair[1].pid && pair[1].cpu_ms >= pair[0].cpu_ms {
            cpu += pair[1].cpu_ms - pair[0].cpu_ms;
            time += pair[1].t_ms - pair[0].t_ms;
        }
    }
    for s in series {
        if let Some(w) = s.written {
            let e = written_by_pid.entry(s.pid).or_default();
            *e = (*e).max(w);
        }
    }
    Some(Figures {
        samples: series.len(),
        span_s: u64::try_from((last.t_ms - first.t_ms) / 1_000).unwrap_or(0),
        rss: range_of(&col(|s| s.rss)),
        fds: optional_range(series, |s| s.fds),
        fd_table: optional_range(series, |s| s.fd_table),
        threads: range_of(&col(|s| u64::from(s.threads))),
        cpu_percent: if time > 0 {
            cpu as f64 * 100.0 / time as f64
        } else {
            0.0
        },
        written: (!written_by_pid.is_empty()).then(|| written_by_pid.values().sum()),
        pids: series
            .iter()
            .map(|s| s.pid)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
    })
}

/// The descriptor figures of a record line: the count when `/proc` lets the harness list them, the
/// table size beside it or in its place.
fn descriptors(f: &Figures) -> String {
    let range = |r: Range| format!("{} / {} / {}", r.start, r.max, r.end);
    match (f.fds, f.fd_table) {
        (Some(fds), Some(table)) => {
            format!("fds {}; descriptor table {}", range(fds), range(table))
        }
        (Some(fds), None) => format!("fds {}", range(fds)),
        (None, Some(table)) => format!(
            "fds not readable (the process is not dumpable); descriptor table {}",
            range(table)
        ),
        (None, None) => "fds not readable".to_owned(),
    }
}

/// The record lines for the series under `dir` and the problems: a node of `nodes` with no relay
/// or core series of [`MIN_SAMPLES`] readings means the sampler did not run for it.
pub fn record(dir: &Path, nodes: &[u32], since_ms: i64) -> Res<(Vec<String>, Vec<String>)> {
    let series = read_series(dir, since_ms)?;
    let mut lines = Vec::new();
    let mut problems = Vec::new();
    for ((node, role), samples) in &series {
        if let Some(f) = figures(samples) {
            lines.push(format!(
                "resources node {node} {role}: {} readings over {} s; rss {:.1} / {:.1} / {:.1} MB (start / max / end); \
                 {}; threads {} / {} / {}; cpu {:.1} % of one core; {}; {} process(es)",
                f.samples,
                f.span_s,
                f.rss.start as f64 / MB as f64,
                f.rss.max as f64 / MB as f64,
                f.rss.end as f64 / MB as f64,
                descriptors(&f),
                f.threads.start,
                f.threads.max,
                f.threads.end,
                f.cpu_percent,
                f.written.map_or_else(
                    || "written not readable (the process is not dumpable)".to_owned(),
                    |w| format!("written {:.1} MB", w as f64 / MB as f64)
                ),
                f.pids,
            ));
        }
    }
    for &node in nodes {
        let has = ["relay", "core"].iter().any(|role| {
            series
                .get(&(node, (*role).to_owned()))
                .is_some_and(|s| s.len() >= MIN_SAMPLES)
        });
        if !has {
            problems.push(format!(
                "node {node} has no relay or core series of {MIN_SAMPLES} readings in {}",
                dir.display()
            ));
        }
    }
    Ok((lines, problems))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\theartwood\nState:\tS (sleeping)\nFDSize:\t256\nVmPeak:\t  300000 kB\nVmRSS:\t   41200 kB\nThreads:\t24\nVoluntary_ctxt_switches:\t5\n";
    // pid 7, command "(heartwood) x", utime 250 ticks and stime 50 ticks.
    const STAT: &str = "7 (heartwood) x) S 1 7 7 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 24 0 1000 1000 1000 18446744073709551615";

    fn fake_proc(root: &Path, pid: u32, rss_kb: u64, utime: u64, fds: usize, write: u64) {
        let dir = root.join(pid.to_string());
        fs::create_dir_all(dir.join("fd")).unwrap();
        for i in 0..fds {
            fs::write(dir.join("fd").join(i.to_string()), "").unwrap();
        }
        fs::write(
            dir.join("status"),
            STATUS.replace("41200", &rss_kb.to_string()),
        )
        .unwrap();
        fs::write(
            dir.join("stat"),
            STAT.replace("250 50", &format!("{utime} 0")),
        )
        .unwrap();
        fs::write(
            dir.join("io"),
            format!("rchar: 1\nwchar: 2\nwrite_bytes: {write}\n"),
        )
        .unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flood-res-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_proc_files_are_read_as_the_kernel_writes_them() {
        assert_eq!(parse_status(STATUS), Some((41_200 * 1024, 24)));
        assert_eq!(parse_stat_cpu_ms(STAT), Some(3_000), "300 ticks of 10 ms");
        assert_eq!(
            parse_io_written("rchar: 1\nwrite_bytes: 4096\n"),
            Some(4096)
        );
        assert_eq!(parse_status("Name: x\n"), None);
        assert_eq!(parse_stat_cpu_ms("7 (x) S 1"), None);
    }

    #[test]
    fn a_process_is_sampled_from_its_pid_file_and_a_gone_one_is_left_out() {
        let proc_root = scratch("proc");
        let devnet = scratch("devnet");
        fake_proc(&proc_root, 11, 40_000, 100, 5, 8192);
        for (node, role, pid) in [(1, "relay", 11), (1, "forger", 12), (2, "relay", 99)] {
            let file = pid_file(&devnet, node, role);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, format!("{pid}\n")).unwrap();
        }
        let procfs = Procfs {
            root: proc_root.clone(),
        };
        let samples = sample_all(&procfs, &devnet, &[1, 2, 3], 5_000);
        assert_eq!(
            samples.len(),
            1,
            "12 and 99 are not running, node 3 has no file"
        );
        let s = &samples[0];
        assert_eq!(
            (s.node, s.role.as_str(), s.pid, s.t_ms),
            (1, "relay", 11, 5_000)
        );
        assert_eq!(
            (s.rss, s.fds, s.threads, s.cpu_ms),
            (40_000 * 1024, Some(5), 24, 1_000)
        );
        assert_eq!(s.written, Some(8192));
        fs::remove_dir_all(&proc_root).unwrap();
        fs::remove_dir_all(&devnet).unwrap();
    }

    #[test]
    fn the_series_are_written_and_read_back_in_time_order() {
        let dir = scratch("series");
        let mk = |t, rss| Sample {
            t_ms: t,
            node: 3,
            role: "relay".into(),
            pid: 9,
            rss,
            fds: Some(7),
            fd_table: Some(64),
            threads: 8,
            cpu_ms: 10,
            written: None,
        };
        append(&dir, &[mk(2_000, 5)]).unwrap();
        append(&dir, &[mk(1_000, 4)]).unwrap();
        append(&dir, &[mk(100, 3)]).unwrap();
        let got = read_series(&dir, 0).unwrap();
        let series = &got[&(3, "relay".to_owned())];
        assert_eq!(
            series.iter().map(|s| s.rss).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        // The readings of an earlier run in the same directory are left out.
        let got = read_series(&dir, 1_000).unwrap();
        let series = &got[&(3, "relay".to_owned())];
        assert_eq!(series.iter().map(|s| s.rss).collect::<Vec<_>>(), vec![4, 5]);
        assert!(dir.join("node3-relay.jsonl").is_file());
        fs::remove_dir_all(&dir).unwrap();
        assert!(read_series(&dir, 0).unwrap().is_empty());
    }

    fn sample(t: i64, pid: u32, rss_mb: u64, fds: u32, cpu_ms: u64, written: u64) -> Sample {
        Sample {
            t_ms: t,
            node: 1,
            role: "relay".into(),
            pid,
            rss: rss_mb * MB,
            fds: Some(fds),
            fd_table: Some(64),
            threads: 20,
            cpu_ms,
            written: Some(written),
        }
    }

    #[test]
    fn the_figures_count_cpu_and_writes_across_a_restart_without_adding_the_counters_up_wrongly() {
        // 10 s apart; CPU grows 500 ms in each of two stretches; the process restarts once.
        let series = vec![
            sample(0, 1, 40, 30, 1_000, 100),
            sample(10_000, 1, 41, 31, 1_500, 200),
            sample(20_000, 2, 39, 29, 100, 50),
            sample(30_000, 2, 45, 35, 600, 80),
        ];
        let f = figures(&series).unwrap();
        assert_eq!((f.samples, f.span_s, f.pids), (4, 30, 2));
        assert_eq!(f.rss.max, 45 * MB);
        assert_eq!(f.fds.map(|r| r.max), Some(35));
        // 1000 ms of CPU over the 20 s inside the two stretches: 5 %.
        assert!((f.cpu_percent - 5.0).abs() < 1e-9, "{}", f.cpu_percent);
        assert_eq!(
            f.written,
            Some(200 + 80),
            "the highest count of each process"
        );
        assert!(figures(&[]).is_none());
    }

    #[test]
    fn a_node_without_a_series_is_a_problem_and_the_figures_are_not_judged() {
        let dir = scratch("record");
        let series: Vec<Sample> = (0..4)
            .map(|i| sample(i * 10_000, 1, 40 + i as u64, 30, i as u64 * 100, 1))
            .collect();
        append(&dir, &series).unwrap();
        let (lines, problems) = record(&dir, &[1], 0).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("resources node 1 relay: 4 readings over 30 s; rss 41.0 / 43.0"),
            "{}",
            lines[0]
        );
        assert!(problems.is_empty());
        let (_, problems) = record(&dir, &[1, 2], 0).unwrap();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("node 2 has no relay or core series"));
        // Readings from before the run began are not the run's: a node whose only series is old
        // has none.
        let (_, problems) = record(&dir, &[1], 1_000_000).unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        // Two readings are too few to say the sampler ran.
        let thin = scratch("thin");
        append(&thin, &series[..2]).unwrap();
        assert_eq!(record(&thin, &[1], 0).unwrap().1.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&thin).unwrap();
    }

    #[test]
    fn a_process_that_keeps_its_descriptors_and_writes_private_is_still_read() {
        let proc_root = scratch("closed-proc");
        fake_proc(&proc_root, 21, 40_000, 100, 0, 0);
        // What the kernel does to a process that is not dumpable: no listing, no io file.
        fs::remove_dir_all(proc_root.join("21").join("fd")).unwrap();
        fs::remove_file(proc_root.join("21").join("io")).unwrap();
        let procfs = Procfs {
            root: proc_root.clone(),
        };
        let s = procfs.sample(1, "relay", 21, 7).expect("a reading");
        assert_eq!((s.rss, s.threads, s.cpu_ms), (40_000 * 1024, 24, 1_000));
        assert_eq!((s.fds, s.fd_table, s.written), (None, Some(256), None));
        assert_eq!(parse_fd_table("Name: x\n"), None);
        // The series holds the null and reads back as a reading.
        let dir = scratch("closed-series");
        append(&dir, std::slice::from_ref(&s)).unwrap();
        let got = read_series(&dir, 0).unwrap();
        assert_eq!(got[&(1, "relay".to_owned())], vec![s]);
        // The record says what was not readable and prints no figure it did not measure.
        let series: Vec<Sample> = (0..3)
            .map(|i| Sample {
                t_ms: i * 10_000,
                node: 1,
                role: "relay".into(),
                pid: 21,
                rss: 40 * MB,
                fds: None,
                fd_table: Some(256),
                threads: 24,
                cpu_ms: 1_000,
                written: None,
            })
            .collect();
        let again = scratch("closed-record");
        append(&again, &series).unwrap();
        let (lines, problems) = record(&again, &[1], 0).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert!(
            lines[0].contains(
                "fds not readable (the process is not dumpable); descriptor table 256 / 256 / 256"
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].contains("written not readable (the process is not dumpable)"),
            "{}",
            lines[0]
        );
        for d in [&proc_root, &dir, &again] {
            fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_sampler_that_could_read_no_live_process_of_a_node_says_so_when_stopped() {
        // The entry is there and its status cannot be read (a directory stands for any refusal).
        let proc_root = scratch("refused-proc");
        let devnet = scratch("refused-devnet");
        let out = scratch("refused-out");
        fs::create_dir_all(proc_root.join("31").join("status")).unwrap();
        fs::write(proc_root.join("31").join("stat"), STAT).unwrap();
        fake_proc(&proc_root, 32, 40_000, 100, 3, 0);
        for (node, pid) in [(1, 31), (2, 32)] {
            let file = pid_file(&devnet, node, "relay");
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, format!("{pid}\n")).unwrap();
        }
        let sampler = Sampler::start(
            Procfs {
                root: proc_root.clone(),
            },
            devnet.clone(),
            vec![1, 2],
            out.clone(),
            50,
            || 1_000,
        );
        std::thread::sleep(Duration::from_millis(200));
        let error = sampler.stop().unwrap_err();
        assert!(error.contains("node 1 relay"), "{error}");
        assert!(!error.contains("node 2"), "{error}");
        // A process that is gone is not a fault.
        fs::remove_dir_all(proc_root.join("31")).unwrap();
        let sampler = Sampler::start(
            Procfs {
                root: proc_root.clone(),
            },
            devnet.clone(),
            vec![1, 2],
            out.clone(),
            50,
            || 1_000,
        );
        std::thread::sleep(Duration::from_millis(120));
        assert!(sampler.stop().unwrap() >= 2);
        for d in [&proc_root, &devnet, &out] {
            fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn a_sampler_reads_the_process_it_is_told_to_and_stops_on_request() {
        // The test process itself, through the real /proc, and a pid file naming it.
        let devnet = scratch("live-devnet");
        let out = scratch("live-out");
        let file = pid_file(&devnet, 1, "relay");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, format!("{}\n", std::process::id())).unwrap();
        let sampler = Sampler::start(
            Procfs::default(),
            devnet.clone(),
            vec![1],
            out.clone(),
            100,
            || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
            },
        );
        std::thread::sleep(Duration::from_millis(450));
        let written = sampler.stop().unwrap();
        assert!(written >= 3, "{written}");
        let series = read_series(&out, 0).unwrap();
        let s = &series[&(1, "relay".to_owned())];
        assert!(s.iter().all(|x| x.pid == std::process::id()
            && x.rss > 0
            && x.fds.is_some_and(|n| n > 0)
            && x.threads > 0));
        fs::remove_dir_all(&devnet).unwrap();
        fs::remove_dir_all(&out).unwrap();
    }
}
