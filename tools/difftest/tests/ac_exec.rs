//! The executor of the asset release's live runs (`difftest ac-live exec`) where it can be tried
//! without a devnet: it starts nothing without both words to run and its binaries, it runs the
//! devnet tool with the recipe's words and no others, a run that cannot be made ends FAILED and
//! the check of the forger with the feature malicious refuses what it should.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ac-exec-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

fn difftest(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_difftest"));
    command
        .arg("ac-live")
        .args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default());
    for (k, v) in env {
        command.env(k, v);
    }
    command.output().expect("difftest runs")
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("a script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("executable");
    path
}

const GO: [(&str, &str); 2] = [("AC_DRILL_GO", "yes"), ("ID_DEVNET_GO", "yes")];

#[test]
fn nothing_starts_without_both_words_the_binaries_and_a_run_directory() {
    let dir = scratch("words");
    let target = dir.join("run");
    let flags = [
        "--heartwood",
        "/nowhere/heartwood",
        "--txgen",
        "/nowhere/txgen",
        "--out",
        target.to_str().unwrap(),
    ];
    let mut args = vec!["exec", "--run", "ac-1"];
    args.extend(flags);
    let none = difftest(&args, &[]);
    assert_eq!(none.status.code(), Some(4), "{}", out(&none));
    assert!(out(&none).contains("AC_DRILL_GO"), "{}", out(&none));
    let one = difftest(&args, &[("AC_DRILL_GO", "yes")]);
    assert_eq!(one.status.code(), Some(4), "{}", out(&one));
    assert!(out(&one).contains("ID_DEVNET_GO"), "{}", out(&one));
    let missing = difftest(&args, &GO);
    assert_eq!(missing.status.code(), Some(4), "{}", out(&missing));
    assert!(out(&missing).contains("is not a file"), "{}", out(&missing));
    let bare = difftest(
        &["exec", "--run", "ac-1"],
        &[GO[0], GO[1], ("AC_NO_BUILD", "1"), ("AC_OUT", "/x")],
    );
    assert_eq!(bare.status.code(), Some(4), "{}", out(&bare));
    assert!(out(&bare).contains("no node binary"), "{}", out(&bare));
    assert!(!target.exists(), "a refused run makes nothing");
    let wrong = difftest(&["exec", "--run", "ac-9"], &GO);
    assert_eq!(wrong.status.code(), Some(2), "{}", out(&wrong));
    let unknown_flag = difftest(&["plan", "--run", "ac-1", "--heartwood", "x"], &[]);
    assert_eq!(
        unknown_flag.status.code(),
        Some(2),
        "{}",
        out(&unknown_flag)
    );
}

#[test]
fn the_devnet_tool_is_called_with_the_recipes_words_and_a_failed_init_ends_the_run_failed() {
    let dir = scratch("init");
    let log = dir.join("calls.txt");
    let fake = script(
        &dir,
        "heartwood",
        &format!(
            "echo \"$@\" >> {}\necho 'no space on the device' >&2\nexit 1",
            log.display()
        ),
    );
    let txgen = script(&dir, "txgen", "exit 0");
    let target = dir.join("run");
    let run = difftest(
        &[
            "exec",
            "--run",
            "ac-2",
            "--heartwood",
            fake.to_str().unwrap(),
            "--txgen",
            txgen.to_str().unwrap(),
            "--out",
            target.to_str().unwrap(),
        ],
        &GO,
    );
    assert_eq!(run.status.code(), Some(1), "{}", out(&run));
    let text = out(&run);
    assert!(text.starts_with("FAILED: ac-2:"), "{text}");
    assert!(text.contains("no space on the device"), "{text}");
    let calls = std::fs::read_to_string(&log).expect("the tool was called");
    let first = calls.lines().next().expect("a call");
    let root = target.join("devnet");
    assert!(
        first.starts_with(&format!(
            "devnet --dir {} init --validators 5 --relays 0 --seat-split 11,11,11,10,10",
            root.display()
        )),
        "{first}"
    );
    assert!(
        first.contains("--milestone-entry 2:seedbed.timeLocks=true"),
        "{first}"
    );
    assert!(
        first.contains("--seed fin-devnet --address-prefix 127.0.0 --epoch-delay 120 --force"),
        "{first}"
    );
    assert_eq!(
        calls.lines().count(),
        1,
        "nothing is started after a failed init: {calls}"
    );
    // The provisional record names what was meant to run.
    let record = std::fs::read_to_string(target.join("run.json")).expect("a record");
    assert!(record.contains("\"run\":\"ac-2\""), "{record}");
}

#[test]
fn the_fork_drill_needs_its_forger_and_refuses_a_release_directory() {
    let dir = scratch("malicious");
    let fake = script(&dir, "heartwood", "exit 0");
    let txgen = script(&dir, "txgen", "exit 0");
    let target = dir.join("run");
    let base = |extra: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = [
            "exec",
            "--run",
            "ac-3",
            "--heartwood",
            fake.to_str().unwrap(),
            "--txgen",
            txgen.to_str().unwrap(),
            "--out",
            target.to_str().unwrap(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let words = |v: &[String]| -> Output {
        let refs: Vec<&str> = v.iter().map(String::as_str).collect();
        difftest(&refs, &GO)
    };
    let none = base(&[]);
    let missing = words(&none);
    assert_eq!(missing.status.code(), Some(1), "{}", out(&missing));
    assert!(
        out(&missing).contains("feature malicious"),
        "{}",
        out(&missing)
    );
    let release = base(&["--malicious", "/b/target/release/heartwood"]);
    let refused = words(&release);
    assert_eq!(refused.status.code(), Some(4), "{}", out(&refused));
    assert!(
        out(&refused).contains("release build directory"),
        "{}",
        out(&refused)
    );
}
