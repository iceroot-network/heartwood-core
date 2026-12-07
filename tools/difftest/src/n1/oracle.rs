//! The previous release as an oracle: the wrapper of `tools/oracle-n1` run as a host process, its
//! JSON lines on stdin and stdout (protocol in `tools/oracle-n1/PROTOCOL.md`). No container.
//!
//! The wrapper runs the previous release's own tooling, which needs the settings of
//! `tools/oracle-n1/lib/difftest.js` in the environment (`N1_DIFFTEST`, `N1_SOLAR_DIR`,
//! `N1_SCRIPTS`, `N1_PROFILE_DIR`, `N1_WORK`, and `N1_NODE` for the scripts). [`Settings`] reads
//! them and refuses to start when one is missing, so that a run never falls back to a guess.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use super::Res;

/// The settings the wrapper needs, from the environment.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The wrapper's script.
    pub server: PathBuf,
    /// The node that runs the wrapper (`N1_NODE`, else `node` on the path).
    pub node: PathBuf,
    /// The variables the wrapper reads, as read.
    pub env: Vec<(String, String)>,
}

/// The variables a run needs.
const REQUIRED: [&str; 5] = [
    "N1_DIFFTEST",
    "N1_SOLAR_DIR",
    "N1_SCRIPTS",
    "N1_PROFILE_DIR",
    "N1_WORK",
];

impl Settings {
    /// Read the settings; `repo` is the repository's root (the wrapper's script is in it).
    pub fn from_env(repo: &Path) -> Res<Settings> {
        let get = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let missing: Vec<&str> = REQUIRED
            .iter()
            .copied()
            .filter(|n| get(n).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "the previous-release oracle needs {} in the environment (see tools/oracle-n1/lib/difftest.js)",
                missing.join(", ")
            ));
        }
        let server = repo.join("tools/oracle-n1/n1-server.js");
        if !server.is_file() {
            return Err(format!("no wrapper at {}", server.display()));
        }
        let mut env: Vec<(String, String)> = REQUIRED
            .iter()
            .map(|n| ((*n).to_owned(), get(n).unwrap_or_default()))
            .collect();
        for optional in ["N1_NODE", "N1_IDENTITY"] {
            if let Some(v) = get(optional) {
                env.push((optional.to_owned(), v));
            }
        }
        let node = get("N1_NODE").map_or_else(|| PathBuf::from("node"), PathBuf::from);
        Ok(Settings { server, node, env })
    }
}

/// A running wrapper.
pub struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
}

impl Oracle {
    /// Start the wrapper and check that it answers.
    pub fn start(settings: &Settings) -> Res<Oracle> {
        let mut command = Command::new(&settings.node);
        command
            .arg(&settings.server)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in &settings.env {
            command.env(k, v);
        }
        // The wrapper must choose the oracle by its own settings only.
        command.env_remove("DIFFTEST_IMAGE").env_remove("SOLAR_DIR");
        let mut child = command
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", settings.node.display()))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("the wrapper has no stdout")?;
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut oracle = Oracle {
            child,
            stdin,
            lines,
            next_id: 0,
        };
        let pong = oracle.call("ping", json!({}), Duration::from_secs(60))?;
        if pong["pong"] != json!(true) {
            return Err(format!("the wrapper answered ping with {pong}"));
        }
        Ok(oracle)
    }

    /// One request and its answer; the error carries the wrapper's class, stage and message.
    pub fn call(&mut self, op: &str, args: Value, timeout: Duration) -> Res<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({"id": id, "op": op, "args": args});
        let stdin = self.stdin.as_mut().ok_or("the wrapper is stopped")?;
        writeln!(stdin, "{request}").map_err(|e| format!("cannot write to the wrapper: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("cannot write to the wrapper: {e}"))?;
        let line = self
            .lines
            .recv_timeout(timeout)
            .map_err(|e| format!("no answer to {op} within {timeout:?}: {e}"))?;
        let answer: Value = serde_json::from_str(&line)
            .map_err(|e| format!("the wrapper's answer is not JSON: {e}"))?;
        if answer["id"] != json!(id) {
            return Err(format!(
                "the wrapper answered request {} to request {id}",
                answer["id"]
            ));
        }
        if answer["ok"] == json!(true) {
            return Ok(answer["result"].clone());
        }
        let error = &answer["error"];
        let text = |k: &str| error[k].as_str().unwrap_or("").to_owned();
        Err(format!(
            "{op}: {} {} {}\n{}",
            text("class"),
            text("stage"),
            text("message"),
            text("tail")
        ))
    }

    /// Stop the wrapper: close its input and wait for it. Only the child this value started.
    pub fn stop(mut self) {
        drop(self.stdin.take());
        if matches!(self.child.try_wait(), Ok(None)) {
            // The wrapper exits at the end of its input; give it a moment, then end this child by handle.
            thread::sleep(Duration::from_millis(300));
            if matches!(self.child.try_wait(), Ok(None)) {
                let _ = self.child.kill();
            }
        }
        let _ = self.child.wait();
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_name_every_missing_variable_and_never_guess() {
        // The test runs without the wrapper's variables unless a developer set them; check only the
        // refusal path with a repository that has no wrapper.
        let err = Settings::from_env(Path::new("/nonexistent-repo")).unwrap_err();
        assert!(err.contains("N1_") || err.contains("no wrapper"), "{err}");
    }
}
