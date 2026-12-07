//! The reference model of the asset layer (`tools/seedbed-model`) as a subject over JSON lines.
//!
//! [`Model::start`] starts `python3 -B -m seedbed driver`; a request is one line of JSON on its
//! standard input and the answer one line on its standard output. The state of the model lives for
//! the session. An answer is an output, a refusal `{ "error": code }`, or a fault of the model
//! `{ "fault": text }`: a fault is an error of the run ([`ModelError::Fault`]), never a refusal and
//! never an answer to compare.
//!
//! The process is the harness's own child: it is stopped by closing its input and waiting for it,
//! and killed, through the handle of the child this module started and nothing else, when it does
//! not end or does not answer in time.
//!
//! The model's plain driver judges an activation by height. A chain with more than one milestone
//! entry is therefore asked only with a request that carries the milestone file and the round
//! schedule (`milestones`); [`Model::ask`] refuses any other `replay` request for such a chain as
//! a fault of the harness, so a by-height answer cannot be taken for the truth.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

/// How long the model may take to answer one request.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(120);

/// How long the model may take to end after its input is closed.
const END_LIMIT: Duration = Duration::from_secs(10);

/// The directory of the model, from the crate's own place in the tree.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../seedbed-model")
}

/// Why the model gave no answer to compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// The model reported a fault of its own.
    Fault(String),
    /// The harness could not ask, or may not ask this.
    Harness(String),
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ModelError::Fault(text) => write!(f, "the model reports a fault: {text}"),
            ModelError::Harness(text) => write!(f, "the model was not asked: {text}"),
        }
    }
}

/// A running model.
#[derive(Debug)]
pub struct Model {
    child: Child,
    input: Option<ChildStdin>,
    answers: Receiver<Result<String, String>>,
    entries: usize,
}

impl Model {
    /// Start the model's driver in `dir` (the directory that holds the package `seedbed`).
    pub fn start(dir: &Path) -> Result<Model, ModelError> {
        let harness = |text: String| ModelError::Harness(text);
        let mut child = Command::new("python3")
            .args(["-B", "-m", "seedbed", "driver"])
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| harness(format!("the driver could not be started: {e}")))?;
        let (input, output) = (child.stdin.take(), child.stdout.take());
        let Some(output) = output else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(harness("the driver has no output".to_owned()));
        };
        let (send, answers) = channel();
        // The lines are read on a thread so that a model that does not answer can be given up on.
        thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                if send.send(line.map_err(|e| e.to_string())).is_err() {
                    break;
                }
            }
        });
        Ok(Model {
            child,
            input,
            answers,
            entries: 1,
        })
    }

    /// Say how many milestone entries the chain the model is asked about has.
    pub fn set_entries(&mut self, entries: usize) {
        self.entries = entries;
    }

    /// Ask one request and return the model's answer: an output or a refusal. A model with no key
    /// pool on does not call back; a call line is then a fault of the harness.
    pub fn ask(&mut self, request: &Value) -> Result<Value, ModelError> {
        self.ask_with(request, &mut |call, _| {
            Err(format!("the model asked for a {call} with no key pool on"))
        })
    }

    /// [`Model::ask`] while the key pool is on: the model may, before it answers, write lines
    /// `{"call": name, "args": {...}}`; `on_call` answers each with the one line the model reads
    /// next (`{"key": hex}` or `{"sig": hex}`). An error of `on_call` ends the request as a fault
    /// of the harness, and the driver is stopped: its pipe is out of step.
    pub fn ask_with(
        &mut self,
        request: &Value,
        on_call: &mut dyn FnMut(&str, &Value) -> Result<Value, String>,
    ) -> Result<Value, ModelError> {
        let harness = |text: String| ModelError::Harness(text);
        if request["op"] == "replay" && self.entries > 1 && request.get("milestones").is_none() {
            return Err(harness(format!(
                "a replay on a chain with {} milestone entries carries no milestones: the answer \
                 would judge an activation by height",
                self.entries
            )));
        }
        self.write(request)?;
        loop {
            let line = match self.answers.recv_timeout(ANSWER_LIMIT) {
                Ok(Ok(line)) => line,
                Ok(Err(error)) => {
                    return Err(harness(format!("the answer could not be read: {error}")));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(harness("the driver ended without an answer".to_owned()));
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.kill();
                    return Err(harness(format!(
                        "no answer within {} s; the driver was killed",
                        ANSWER_LIMIT.as_secs()
                    )));
                }
            };
            let answer: Value = serde_json::from_str(&line)
                .map_err(|e| harness(format!("the answer is not JSON: {e}")))?;
            if let Some(call) = answer.get("call").and_then(Value::as_str) {
                let reply = match on_call(call, &answer["args"]) {
                    Ok(reply) => reply,
                    Err(error) => {
                        self.kill();
                        return Err(harness(format!("a {call} call of the model: {error}")));
                    }
                };
                self.write(&reply)?;
                continue;
            }
            return match answer.get("fault") {
                Some(fault) => Err(ModelError::Fault(
                    fault
                        .as_str()
                        .map_or_else(|| fault.to_string(), str::to_owned),
                )),
                None => Ok(answer),
            };
        }
    }

    /// Write one line to the driver.
    fn write(&mut self, line: &Value) -> Result<(), ModelError> {
        let harness = |text: String| ModelError::Harness(text);
        let input = (self.input.as_mut()).ok_or_else(|| harness("the driver is stopped".into()))?;
        let mut text = line.to_string();
        text.push('\n');
        (input
            .write_all(text.as_bytes())
            .and_then(|()| input.flush()))
        .map_err(|e| harness(format!("the request could not be written: {e}")))
    }

    /// Kill the child this value started, by its own handle.
    fn kill(&mut self) {
        self.input = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Stop the model: close its input and wait for it to end by itself. Returns whether it ended
    /// with status 0; a driver that does not end within the limit is killed and that is `false`.
    pub fn stop(mut self) -> bool {
        self.input = None;
        let started = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if started.elapsed() < END_LIMIT => {
                    thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    self.kill();
                    return false;
                }
            }
        }
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        // A child that already ended is only reaped; one that still runs is killed.
        self.kill();
    }
}
