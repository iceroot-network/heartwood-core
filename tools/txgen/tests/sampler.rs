//! The memory sampler: rows read from a `/proc` tree (a fake one made here, and the real one for this
//! process), the file it writes and the series the judge takes from it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use heartwood_txgen::sampler::{
    Row, Target, dir_bytes, last_store, preamble, read_rows, read_series, read_targets, sample,
    tree_rss,
};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("sampler-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a directory");
    dir
}

/// A process of the fake tree: its `stat` (the command name holds a space and a parenthesis, as real
/// ones may) and its `status` with `rss_kib` of resident memory.
fn process(proc: &Path, pid: u32, parent: u32, rss_kib: u64) {
    let dir = proc.join(pid.to_string());
    fs::create_dir_all(&dir).expect("a process");
    fs::write(
        dir.join("stat"),
        format!("{pid} (heart (wood) x) S {parent} 1 1 0 -1 4194560 100 0 0 0 5 5 0 0 20 0 1 0 100 1000 100 18446744073709551615\n"),
    )
    .expect("stat");
    fs::write(
        dir.join("status"),
        format!("Name:\tx\nVmPeak:\t999999 kB\nVmRSS:\t{rss_kib} kB\nThreads:\t1\n"),
    )
    .expect("status");
}

#[test]
fn the_memory_of_a_process_is_its_own_and_that_of_every_process_under_it() {
    let proc = scratch("tree");
    process(&proc, 10, 1, 1_000);
    process(&proc, 11, 10, 2_000);
    process(&proc, 12, 11, 4_000);
    process(&proc, 20, 1, 500);
    fs::create_dir_all(proc.join("self")).expect("a non-process entry");
    assert_eq!(tree_rss(&proc, 10), Some((1_000 + 2_000 + 4_000) * 1024));
    assert_eq!(tree_rss(&proc, 11), Some((2_000 + 4_000) * 1024));
    assert_eq!(tree_rss(&proc, 20), Some(500 * 1024));
    assert_eq!(tree_rss(&proc, 99), None, "a process that is not there");
}

#[test]
fn the_real_proc_tree_shows_this_process() {
    if !Path::new("/proc/self/status").exists() {
        return;
    }
    let mine = tree_rss(Path::new("/proc"), std::process::id()).expect("this process");
    assert!(mine > 100_000, "{mine}");
}

#[test]
fn the_store_disk_is_what_is_allocated_under_the_directory() {
    let dir = scratch("store");
    fs::create_dir_all(dir.join("a/b")).expect("directories");
    fs::write(dir.join("a/one"), vec![7_u8; 40_000]).expect("a file");
    fs::write(dir.join("a/b/two"), vec![7_u8; 9_000]).expect("a file");
    let bytes = dir_bytes(&dir);
    assert!((49_000..=70_000).contains(&bytes), "{bytes}");
    assert_eq!(dir_bytes(&dir.join("nowhere")), 0);
}

#[test]
fn recorded_processes_are_read_strictly() {
    let text = "# the pids\nn1-relay\t10\t/data/n1\n\nn2-forger\t20\n";
    let targets = read_targets(text).expect("targets");
    assert_eq!(
        targets,
        [
            Target {
                name: "n1-relay".to_owned(),
                pid: 10,
                store: Some(PathBuf::from("/data/n1")),
            },
            Target {
                name: "n2-forger".to_owned(),
                pid: 20,
                store: None,
            },
        ]
    );
    for bad in [
        "n1\n",
        "n1\tx\n",
        "n1\t1\n n1\t2\n",
        "n 1\t1\n",
        "a\t1\tb\tc\n",
        "n1\t1\nn1\t2\n",
    ] {
        assert!(read_targets(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn rows_round_trip_and_the_series_leave_out_what_was_not_running() {
    let proc = scratch("rows");
    process(&proc, 10, 1, 1_000);
    let store = scratch("rows-store");
    fs::write(store.join("db"), vec![1_u8; 20_000]).expect("a file");
    let targets = [
        Target {
            name: "n1-relay".to_owned(),
            pid: 10,
            store: Some(store),
        },
        Target {
            name: "n2-forger".to_owned(),
            pid: 77,
            store: None,
        },
    ];
    let rows = sample(&proc, &targets, 54);
    assert_eq!(rows[0].rss, Some(1_000 * 1024));
    assert!(rows[0].store.is_some_and(|s| s >= 20_000));
    assert_eq!((rows[1].rss, rows[1].store), (None, None));
    for row in &rows {
        assert_eq!(&Row::parse(&row.line()).expect("a row"), row);
    }
    let mut text = preamble();
    for height in [54, 55, 56] {
        for row in sample(&proc, &targets, height) {
            text.push_str(&row.line());
            text.push('\n');
        }
    }
    assert_eq!(read_rows(&text).expect("rows").len(), 6);
    let series = read_series(&text).expect("series");
    assert_eq!(series.keys().collect::<Vec<_>>(), ["n1-relay"]);
    assert_eq!(
        series["n1-relay"],
        [(54, 1_000 * 1024), (55, 1_000 * 1024), (56, 1_000 * 1024)]
    );
    let last = last_store(&text).expect("stores");
    assert_eq!(last["n1-relay"].0, 56);
    assert!(Row::parse("1\tn\tx\t-\t-").is_err());
    assert!(Row::parse("1\tn\t2\t-").is_err());
}

#[test]
fn the_program_takes_one_sample_a_call_and_appends_to_the_file() {
    let proc = scratch("bin-proc");
    process(&proc, 10, 1, 3_000);
    let dir = scratch("bin");
    let pids = dir.join("pids");
    fs::write(&pids, "n1-relay\t10\n").expect("pids");
    let out = dir.join("memory.tsv");
    let run = |height: &str| {
        Command::new(env!("CARGO_BIN_EXE_memory-sampler"))
            .args([
                "--pids",
                pids.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ])
            .args([
                "--proc",
                proc.to_str().unwrap(),
                "--once",
                "--height",
                height,
            ])
            .output()
            .expect("the program runs")
    };
    for height in ["7", "8"] {
        let output = run(height);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // A process that restarted is read under its new pid at the next sample.
    process(&proc, 11, 1, 3_500);
    fs::write(&pids, "n1-relay\t11\n").expect("pids");
    assert!(run("9").status.success());
    let text = fs::read_to_string(&out).expect("the file");
    assert!(text.starts_with("# memory-sampler/1\n"), "{text}");
    assert_eq!(text.matches("# memory-sampler/1").count(), 1);
    assert_eq!(
        read_series(&text).expect("series")["n1-relay"],
        [(7, 3_000 * 1024), (8, 3_000 * 1024), (9, 3_500 * 1024)]
    );
    // A file with a process listed twice is refused, and the program says so.
    fs::write(&pids, "a\t1\na\t2\n").expect("pids");
    let refused = run("10");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("listed twice"));
    // Without a node and without --once, it asks for one.
    let no_node = Command::new(env!("CARGO_BIN_EXE_memory-sampler"))
        .args([
            "--pids",
            pids.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .expect("the program runs");
    assert!(!no_node.status.success());
}
