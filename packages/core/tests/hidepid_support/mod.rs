//! Commands of the binary run with `/proc` mounted `hidepid=2`, as on a host whose guide for
//! hardening a server mounts it so. There a process that is not dumpable (a node that holds keys,
//! and the stub node) is shown to root only, not even to its own user.
//!
//! The commands run one after another in a new user, mount and pid namespace (`unshare`, no root
//! and no sudo): a `/proc` of its own is mounted there with `hidepid=2`, and every capability is
//! dropped (`setpriv`), so that the user is as any user is on such a host. Every process of the run
//! ends with the namespace, when its last command has returned. A host that allows no such
//! namespace or mount (a sandbox, a runner that restricts user namespaces) gives the reason, and
//! the test that asked says that it skipped the run.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

/// What one command of a run gave.
pub struct Step {
    /// Its exit status, `None` when a signal ended it.
    pub code: Option<i32>,
    /// What it printed.
    pub stdout: String,
    /// What it printed as errors.
    pub stderr: String,
}

/// The shell line that mounts the namespace's `/proc` with `hidepid=2`, drops every capability
/// and runs the script `$0`.
const ENTER: &str = "mount -t proc -o hidepid=2 proc /proc && exec setpriv --inh-caps=-all --bounding-set=-all sh \"$0\"";

/// `unshare` of a user, mount and pid namespace, the caller mapped to root there, running `sh -c
/// <line> <script>`.
fn namespace(line: &str, script: &Path) -> Command {
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--mount", "--pid", "--fork"])
        .args(["sh", "-c", line])
        .arg(script);
    command
}

/// `word` quoted for `sh`.
fn quoted(word: &OsStr) -> String {
    let word = String::from_utf8_lossy(word.as_bytes());
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Run `commands` in order with `/proc` mounted `hidepid=2`, their files in `scratch` (a directory
/// of the test's own); `Err` with the reason when this host does not allow it.
pub fn run(scratch: &Path, commands: &[Command]) -> Result<Vec<Step>, String> {
    let dir = scratch.join("hidepid");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let probe = dir.join("probe.sh");
    fs::write(&probe, "exit 0\n").unwrap();
    let tried = namespace(ENTER, &probe).output();
    match tried {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let why = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "no user namespace with /proc mounted hidepid=2 here ({}): {}",
                out.status,
                why.trim()
            ));
        }
        Err(e) => return Err(format!("unshare cannot be run here: {e}")),
    }
    let mut script = String::new();
    for (n, command) in commands.iter().enumerate() {
        let mut line = String::from("(");
        if let Some(cwd) = command.get_current_dir() {
            let _ = write!(line, "cd {} && ", quoted(cwd.as_os_str()));
        }
        line.push_str("exec env");
        // `env` takes its options (the removed variables) before the first assignment.
        for (name, _) in command.get_envs().filter(|(_, value)| value.is_none()) {
            let _ = write!(line, " -u {}", quoted(name));
        }
        for (name, value) in command.get_envs() {
            if let Some(value) = value {
                let mut pair = name.to_os_string();
                pair.push("=");
                pair.push(value);
                let _ = write!(line, " {}", quoted(&pair));
            }
        }
        let _ = write!(line, " {}", quoted(command.get_program()));
        for arg in command.get_args() {
            let _ = write!(line, " {}", quoted(arg));
        }
        let out = |what: &str| quoted(dir.join(format!("{n}.{what}")).as_os_str());
        let _ = writeln!(
            line,
            ") </dev/null >{} 2>{}; echo $? >{}",
            out("out"),
            out("err"),
            out("rc")
        );
        script.push_str(&line);
    }
    let path = dir.join("run.sh");
    fs::write(&path, script).unwrap();
    let ran = namespace(ENTER, &path).output().unwrap();
    assert!(
        ran.status.success(),
        "the run in the namespace failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let read = |n: usize, what: &str| fs::read_to_string(dir.join(format!("{n}.{what}")));
    let steps = (0..commands.len()).map(|n| {
        let rc: i32 = read(n, "rc").unwrap().trim().parse().unwrap();
        Step {
            // The shell gives 128 + the signal for a command a signal ended.
            code: (rc < 128).then_some(rc),
            stdout: read(n, "out").unwrap(),
            stderr: read(n, "err").unwrap(),
        }
    });
    Ok(steps.collect())
}

/// A command that succeeds when the process whose pid the file at `pid_file` holds is hidden
/// from its own user: its `/proc/<pid>` is not there.
pub fn hidden(pid_file: &Path) -> Command {
    let mut command = Command::new("sh");
    command
        .args([
            "-c",
            "pid=$(cat \"$0\") && [ -n \"$pid\" ] && [ ! -e /proc/$pid ]",
        ])
        .arg(pid_file);
    command
}
