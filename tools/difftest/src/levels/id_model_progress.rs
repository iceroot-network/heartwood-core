//! Progress lines of a long `id-model` run, on stderr.
//!
//! A run of many thousand sequences can take hours, and its result is printed only at the end, so a
//! run that is stopped at a time limit would leave nothing. This module prints, as the run goes:
//!
//! - a line at the start: seed, number of sequences, commit (when `git` can name it);
//! - a line after every `EVERY_SEQUENCES` sequences or every `EVERY` seconds, whichever comes
//!   first: sequences done, differences so far, blocks and transactions so far, seconds elapsed;
//! - a line at the end.
//!
//! A run that is stopped by a signal (the SIGTERM of `timeout`) ends without any line from the runner
//! itself: the crate forbids unsafe code and depends on no signal library, so the runner cannot
//! install a handler. A small watcher process (`Sentinel`, `id_model_watch.py`) is told the count
//! after every sequence; when the runner goes away without having said that the run ended, or the
//! watcher is signalled in the same process group, the watcher prints
//! `id-model: STOPPED after N sequences, D differences so far`.

use std::io::Write;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

/// A progress line after this many sequences.
pub const EVERY_SEQUENCES: u64 = 100;
/// A progress line after this long, if the sequences have not come first.
pub const EVERY: Duration = Duration::from_secs(30);

/// What the run has done so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// The sequences done.
    pub sequences: u64,
    /// The differences found (against the model, and by the production state machine's half).
    pub differences: u64,
    /// The blocks the model applied.
    pub blocks: u64,
    /// The transactions the model accepted into blocks.
    pub transactions: u64,
}

/// The line at the start of a run.
pub fn start_line(seed: u64, total: u64, commit: Option<&str>) -> String {
    match commit {
        Some(commit) => format!("id-model: start, seed {seed}, {total} sequences, commit {commit}"),
        None => format!("id-model: start, seed {seed}, {total} sequences"),
    }
}

/// A progress line.
pub fn progress_line(total: u64, counts: &Counts, elapsed: Duration) -> String {
    format!(
        "id-model: progress {}/{total} sequences, {} differences, {} blocks, {} transactions, {:.1} s",
        counts.sequences,
        counts.differences,
        counts.blocks,
        counts.transactions,
        elapsed.as_secs_f64()
    )
}

/// The line at the end of a run that finished.
pub fn finish_line(total: u64, counts: &Counts, elapsed: Duration) -> String {
    format!(
        "id-model: finished {}/{total} sequences, {} differences, {} blocks, {} transactions, {:.1} s",
        counts.sequences,
        counts.differences,
        counts.blocks,
        counts.transactions,
        elapsed.as_secs_f64()
    )
}

/// The watcher process that reports a run that was stopped.
struct Sentinel {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl Sentinel {
    /// Start the watcher (`python3` on the path); `None` if it cannot start (the run goes on).
    fn start() -> Option<Sentinel> {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/src/levels/id_model_watch.py");
        let mut child = Command::new("python3")
            .args(["-I", "-B", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take();
        Some(Sentinel { child, stdin })
    }

    fn tell(&mut self, counts: &Counts) {
        if let Some(stdin) = &mut self.stdin {
            let line = format!("S {} {}\n", counts.sequences, counts.differences);
            if stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.flush())
                .is_err()
            {
                self.stdin = None;
            }
        }
    }
}

impl Drop for Sentinel {
    fn drop(&mut self) {
        // the run ended by itself (a result, an error or a panic that unwinds): say so, so that the
        // watcher stays silent
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"done\n");
            let _ = stdin.flush();
        }
        let _ = self.child.wait();
    }
}

/// The progress of one run: prints the lines and tells the watcher.
pub struct Progress {
    total: u64,
    started: Instant,
    last_at: Instant,
    last_sequences: u64,
    sentinel: Option<Sentinel>,
    sink: Box<dyn FnMut(&str)>,
}

fn stderr_line(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{line}");
    let _ = err.flush();
}

/// The short id of the commit the harness source is at, when `git` can say.
fn commit() -> Option<String> {
    let out = Command::new("git")
        .args([
            "-C",
            env!("CARGO_MANIFEST_DIR"),
            "rev-parse",
            "--short=8",
            "HEAD",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim();
    (out.status.success() && !text.is_empty()).then(|| text.to_string())
}

impl Progress {
    /// Progress on stderr, flushed per line, with the watcher for a stopped run; prints the start line.
    pub fn stderr(seed: u64, total: u64) -> Progress {
        let mut progress = Progress::with_sink(total, Box::new(stderr_line), Sentinel::start());
        let line = start_line(seed, total, commit().as_deref());
        (progress.sink)(&line);
        progress
    }

    fn with_sink(total: u64, sink: Box<dyn FnMut(&str)>, sentinel: Option<Sentinel>) -> Progress {
        let now = Instant::now();
        Progress {
            total,
            started: now,
            last_at: now,
            last_sequences: 0,
            sentinel,
            sink,
        }
    }

    /// Whether a progress line is due with `sequences` done at `now`.
    fn due(&self, sequences: u64, now: Instant) -> bool {
        sequences.saturating_sub(self.last_sequences) >= EVERY_SEQUENCES
            || now.saturating_duration_since(self.last_at) >= EVERY
    }

    /// One sequence is done: tell the watcher, and print a line if one is due.
    pub fn observe(&mut self, counts: &Counts) {
        if let Some(sentinel) = &mut self.sentinel {
            sentinel.tell(counts);
        }
        let now = Instant::now();
        if self.due(counts.sequences, now) {
            self.last_at = now;
            self.last_sequences = counts.sequences;
            let line = progress_line(
                self.total,
                counts,
                now.saturating_duration_since(self.started),
            );
            (self.sink)(&line);
        }
    }

    /// The run finished: print the last line and let the watcher go quietly.
    pub fn finish(&mut self, counts: &Counts) {
        let line = finish_line(self.total, counts, self.started.elapsed());
        (self.sink)(&line);
        self.sentinel = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn counts(sequences: u64) -> Counts {
        Counts {
            sequences,
            differences: 2,
            blocks: 410,
            transactions: 1290,
        }
    }

    #[test]
    fn the_lines_name_the_counts_and_the_seconds() {
        assert_eq!(
            start_line(7, 200, Some("0123abcd")),
            "id-model: start, seed 7, 200 sequences, commit 0123abcd"
        );
        assert_eq!(
            start_line(7, 200, None),
            "id-model: start, seed 7, 200 sequences"
        );
        assert_eq!(
            progress_line(200, &counts(100), Duration::from_millis(12_345)),
            "id-model: progress 100/200 sequences, 2 differences, 410 blocks, 1290 transactions, 12.3 s"
        );
        assert_eq!(
            finish_line(200, &counts(200), Duration::from_secs(60)),
            "id-model: finished 200/200 sequences, 2 differences, 410 blocks, 1290 transactions, 60.0 s"
        );
    }

    #[test]
    fn a_line_comes_every_hundred_sequences_or_thirty_seconds() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&lines);
        let mut progress = Progress::with_sink(
            1000,
            Box::new(move |line| seen.borrow_mut().push(line.to_string())),
            None,
        );
        for done in 1..=250 {
            progress.observe(&counts(done));
        }
        // lines at 100 and 200 (a run this quick never reaches thirty seconds)
        assert_eq!(lines.borrow().len(), 2);
        assert!(lines.borrow()[0].contains("progress 100/1000"));
        assert!(lines.borrow()[1].contains("progress 200/1000"));
        // the time rule: thirty seconds after the last line, a line is due with few sequences done
        let later = progress.last_at + EVERY;
        assert!(progress.due(201, later));
        assert!(!progress.due(201, progress.last_at + EVERY - Duration::from_secs(1)));
        progress.finish(&counts(250));
        assert!(lines.borrow()[2].starts_with("id-model: finished 250/1000"));
    }
}
