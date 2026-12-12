//! The process table of `status`: a running node's CPU use and resident memory, from `/proc` on
//! Linux (from `/bin/ps`, with an explicit argv, elsewhere), and the table's text.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::errors::ProcessError;
use crate::seams::StatusRow;
use crate::supervisor::{VERSION, at};

/// The unit of the times in `/proc/<pid>/stat`: the kernel's `USER_HZ`, 100 on every
/// architecture a node runs on.
const USER_HZ: f64 = 100.0;

/// A running process's resource use.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// CPU use since the process started, in percent of one core.
    pub cpu_percent: f64,
    /// Resident memory, in bytes.
    pub rss_bytes: u64,
    /// How long the process has run, from its start time in `/proc/<pid>/stat`; `None` from
    /// `/bin/ps` or when the start time cannot be read.
    pub age: Option<Duration>,
}

/// The resource use of `pid`.
pub fn sample(pid: u32) -> Result<Sample, ProcessError> {
    if cfg!(target_os = "linux") {
        from_proc(pid)
    } else {
        from_ps(pid)
    }
}

/// Check the absolute launch path against this CLI's executable. The node's command line stays
/// readable when it is undumpable. Use ctime so replacing the executable with a file that
/// preserves an old mtime still invalidates this check. Leave room for `/proc` clock rounding.
pub(crate) fn running_version(pid: u32, age: Duration, sampled_ms: i64) -> Option<&'static str> {
    let exe = std::env::current_exe().ok()?;
    let path = exe.as_os_str().as_encoded_bytes();
    let mut argv0 = vec![0; path.len() + 1];
    let mut cmdline = File::open(format!("/proc/{pid}/cmdline")).ok()?;
    cmdline.read_exact(&mut argv0).ok()?;
    let binary = fs::metadata("/proc/self/exe").ok()?;
    let changed_ms = binary
        .ctime()
        .checked_mul(1000)?
        .checked_add(binary.ctime_nsec() / 1_000_000)?;
    let started_ms = sampled_ms.checked_sub(age.as_millis().try_into().ok()?)?;
    (argv0.strip_suffix(b"\0")? == path && started_ms.checked_sub(changed_ms)? > 20)
        .then_some(VERSION)
}

/// The resource use of `pid` from `/proc`: user and system time over the process's age, `VmRSS`,
/// and the age itself (the system's uptime minus the process's start time). `/proc/<pid>/stat`
/// and `status` stay readable for a process that is not dumpable.
pub fn from_proc(pid: u32) -> Result<Sample, ProcessError> {
    let read = |path: String| at(Path::new(&path), fs::read_to_string(&path));
    let stat = read(format!("/proc/{pid}/stat"))?;
    // The fields after the command name, which is in parentheses and may hold anything; the
    // first of them is field 3.
    let fields: Vec<f64> = stat
        .rsplit_once(") ")
        .map(|(_, rest)| rest.split(' ').map(|f| f.parse().unwrap_or(0.0)).collect())
        .unwrap_or_default();
    let field = |n: usize| fields.get(n - 3).copied().unwrap_or(0.0) / USER_HZ;
    let uptime = read("/proc/uptime".into())?;
    let uptime = uptime
        .split(' ')
        .next()
        .and_then(|up| up.parse::<f64>().ok())
        .unwrap_or_default();
    let start = field(22);
    let age = uptime - start;
    let known_age = Duration::try_from_secs_f64(age)
        .ok()
        .filter(|_| start > 0.0);
    let status = read(format!("/proc/{pid}/status"))?;
    let rss = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let rss_kb: u64 = rss
        .and_then(|kb| kb.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0);
    Ok(Sample {
        cpu_percent: if age > 0.0 {
            (field(14) + field(15)) / age * 100.0
        } else {
            0.0
        },
        rss_bytes: rss_kb.saturating_mul(1024),
        age: known_age,
    })
}

/// The resource use of `pid` from `/bin/ps -o %cpu=,rss= -p <pid>`.
pub fn from_ps(pid: u32) -> Result<Sample, ProcessError> {
    let ps = Path::new("/bin/ps");
    let output = Command::new(ps)
        .args(["-o", "%cpu=,rss=", "-p", &pid.to_string()])
        .output();
    let output = String::from_utf8_lossy(&at(ps, output)?.stdout).into_owned();
    match output.split_whitespace().collect::<Vec<_>>().as_slice() {
        [cpu, kb] => Ok(Sample {
            cpu_percent: cpu.parse().unwrap_or(0.0),
            rss_bytes: kb.parse::<u64>().unwrap_or(0).saturating_mul(1024),
            age: None,
        }),
        _ => at(ps, Err(std::io::Error::other(format!("no process {pid}")))),
    }
}

/// The table of `rows`, with its header: ID, Name, Version, Status, Uptime, Restarts, CPU, RAM.
pub fn render(rows: &[StatusRow]) -> String {
    let header = [
        "ID", "Name", "Version", "Status", "Uptime", "Restarts", "CPU", "RAM",
    ];
    let mut table = vec![header.map(str::to_owned)];
    for row in rows {
        let or_dash = |cell: Option<String>| cell.unwrap_or_else(|| "-".into());
        table.push([
            or_dash(row.pid.map(|pid| pid.to_string())),
            row.name.clone(),
            row.version.clone(),
            row.status.name().to_owned(),
            or_dash(row.uptime.map(pretty_time)),
            row.restarts.to_string(),
            or_dash(row.cpu_percent.map(|cpu| format!("{cpu:.1}%"))),
            or_dash(row.rss_bytes.map(pretty_bytes)),
        ]);
    }
    let widths: [usize; 8] = std::array::from_fn(|column| {
        let cells = table.iter().filter_map(|row| row.get(column));
        cells.map(|cell| cell.chars().count()).max().unwrap_or(0)
    });
    let line = |row: &[String; 8]| {
        let cells = row.iter().zip(widths).map(|(cell, w)| format!("{cell:w$}"));
        format!("{}\n", cells.collect::<Vec<_>>().join("  ").trim_end())
    };
    table.iter().map(line).collect()
}

/// The rows as a JSON array, one object per row with the table's facts in numbers: `pid`, `name`,
/// `version`, `status`, `uptimeSeconds`, `restarts`, `cpuPercent` and `rssBytes` (`null` where the
/// table shows `-`), and a line end.
pub fn render_json(rows: &[StatusRow]) -> String {
    let rows = rows.iter().map(|row| {
        serde_json::json!({
            "pid": row.pid,
            "name": row.name,
            "version": row.version,
            "status": row.status.name(),
            "uptimeSeconds": row.uptime.map(|uptime| uptime.as_secs()),
            "restarts": row.restarts,
            "cpuPercent": row.cpu_percent,
            "rssBytes": row.rss_bytes,
        })
    });
    format!("{}\n", serde_json::Value::Array(rows.collect()))
}

/// `1d 2h`, `2h 3m`, `3m 4s` or `5s`.
fn pretty_time(duration: Duration) -> String {
    let s = duration.as_secs();
    match (s / 86_400, s / 3_600 % 24, s / 60 % 60) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, m) => format!("{m}m {}s", s % 60),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// Bytes in decimal units, as `pretty-bytes` writes them: `512 B`, `52.3 MB`.
fn pretty_bytes(bytes: u64) -> String {
    let (mut value, mut unit) = (bytes as f64, "B");
    for next in ["kB", "MB", "GB", "TB"] {
        if value < 1000.0 {
            break;
        }
        (value, unit) = (value / 1000.0, next);
    }
    match unit {
        "B" => format!("{bytes} B"),
        _ => format!("{value:.1} {unit}"),
    }
}
