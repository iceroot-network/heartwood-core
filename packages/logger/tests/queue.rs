//! A short queue loses no line: the logging call waits for the writer thread instead. The
//! queue's length is the one asked for, and the writer's default unless one is asked for.

use std::fs;
use std::io::{self, Write};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use heartwood_kernel::clock::SystemClock;
use heartwood_logger::driver::lossless;
use heartwood_logger::rotation::current_name;
use heartwood_logger::{Level, LineLayer, LoggerOptions, init};
use tracing::Dispatch;
use tracing::dispatcher::with_default;
use tracing_subscriber::Registry;
use tracing_subscriber::layer::SubscriberExt;

#[test]
fn a_queue_of_two_lines_writes_every_line_in_order() {
    let dir = std::env::temp_dir().join(format!("heartwood-logger-queue-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let options = LoggerOptions {
        console: None,
        queue_lines: 2,
        ..LoggerOptions::default()
    };
    let guard = init(&options, &dir, "root-testnet-forger").unwrap();
    for n in 0..500 {
        heartwood_kernel::info!("line {n}");
    }
    drop(guard);
    let text = fs::read_to_string(dir.join(current_name("root-testnet-forger"))).unwrap();
    let lines: Vec<String> = (text.lines())
        .map(|line| line.split_once("] ").unwrap().1.to_owned())
        .collect();
    let expected: Vec<String> = (0..500).map(|n| format!("INFO: line {n}")).collect();
    assert_eq!(lines, expected);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_queue_is_the_writers_default_unless_one_is_asked_for() {
    let default = LoggerOptions::default().queue_lines;
    let limit = tracing_appender::non_blocking::DEFAULT_BUFFERED_LINES_LIMIT;
    assert_eq!((default, limit), (128_000, 128_000));
}

/// A writer that says when a write starts and stalls it until it is let go (or its sender is
/// dropped, which lets every later write through).
struct Stalled {
    started: Sender<()>,
    go: Receiver<()>,
    written: Arc<Mutex<Vec<u8>>>,
}

impl Write for Stalled {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.started.send(());
        let _ = self.go.recv();
        self.written.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_queue_of_one_line_makes_a_logging_call_wait_behind_a_stalled_writer_and_loses_nothing() {
    let (started, writes) = channel();
    let (go, stalled) = channel();
    let written = Arc::new(Mutex::new(Vec::new()));
    let writer = Stalled {
        started,
        go: stalled,
        written: Arc::clone(&written),
    };
    let (writer, guard) = lossless(writer, 1);
    let layer = LineLayer::new(false, Arc::new(SystemClock));
    let layer = layer.output(Level::Info, false, Box::new(writer));
    let dispatch = Dispatch::new(Registry::default().with(layer));
    let log = |n: u32| with_default(&dispatch, || heartwood_kernel::info!("line {n}"));
    // The writer thread takes the first line and stalls on it; the second takes the queue's one
    // place; the third call waits for that place.
    log(0);
    writes.recv_timeout(Duration::from_secs(10)).unwrap();
    log(1);
    let (done, finished) = channel();
    let third = dispatch.clone();
    let caller = thread::spawn(move || {
        with_default(&third, || heartwood_kernel::info!("line 2"));
        done.send(()).unwrap();
    });
    let waited = finished.recv_timeout(Duration::from_millis(500));
    assert!(waited.is_err(), "the third call did not wait");
    drop(go);
    finished.recv_timeout(Duration::from_secs(10)).unwrap();
    caller.join().unwrap();
    drop(guard);
    let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = (text.lines())
        .map(|line| line.split_once("] ").unwrap().1)
        .collect();
    assert_eq!(lines, ["INFO: line 0", "INFO: line 1", "INFO: line 2"]);
}
