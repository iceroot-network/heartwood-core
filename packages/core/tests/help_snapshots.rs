//! The help texts as the `heartwood` binary prints them, against the golden files in
//! `tests/golden/help/` (one per command: `heartwood.txt` for `heartwood --help`, `relay-start.txt`
//! for `heartwood relay start --help`, `all-stop.txt` for `heartwood stop all --help`). Rebless
//! with `HEARTWOOD_BLESS=1`. The golden files are those of a build without the `devnet` and
//! `difftest` features, which add commands and flags; a build with either still checks that every
//! command has its file and that no help text holds words that are not for operators.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::CommandFactory;
use heartwood_core::commands::Cli;

/// Words no help text may hold.
const FORBIDDEN: [&str; 4] = ["the reference", "PROVISIONAL", "later group", "reference's"];

/// Whether the help texts of this build are the golden files'.
const GOLDEN_BUILD: bool = !cfg!(feature = "devnet") && !cfg!(feature = "difftest");

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/help")
}

/// The command paths of the tree below `command`: visible ones, and the hidden `all` group.
fn paths(command: &clap::Command, above: &[String], into: &mut Vec<Vec<String>>) {
    for sub in command.get_subcommands() {
        let name = sub.get_name();
        let shown = !sub.is_hide_set() || (above.is_empty() && name == "all");
        if name == "help"
            || !shown
            || (above.first().is_some_and(|f| f == "all") && sub.is_hide_set())
        {
            continue;
        }
        let mut path = above.to_vec();
        path.push(name.to_owned());
        into.push(path.clone());
        paths(sub, &path, into);
    }
}

fn help(words: &[String]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .args(words)
        .arg("--help")
        .env_remove("COLUMNS")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{words:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn file_name(path: &[String]) -> String {
    match path.is_empty() {
        true => "heartwood.txt".to_owned(),
        false => format!("{}.txt", path.join("-")),
    }
}

#[test]
fn every_help_text_matches_its_golden_file() {
    let mut all = vec![Vec::new()];
    paths(&Cli::command(), &[], &mut all);
    let bless = std::env::var_os("HEARTWOOD_BLESS").is_some();
    let dir = golden_dir();
    let mut differ = Vec::new();
    for path in &all {
        let text = help(path);
        for word in FORBIDDEN {
            assert!(!text.contains(word), "{path:?} says {word:?}:\n{text}");
        }
        let file = dir.join(file_name(path));
        if !GOLDEN_BUILD {
            continue;
        }
        if bless {
            fs::create_dir_all(&dir).unwrap();
            fs::write(&file, &text).unwrap();
        } else if fs::read_to_string(&file).ok().as_deref() != Some(text.as_str()) {
            differ.push(file_name(path));
        }
    }
    assert!(
        differ.is_empty(),
        "help differs from (or has no) golden file: {differ:?}; rebless with HEARTWOOD_BLESS=1"
    );
    if GOLDEN_BUILD {
        let wanted: Vec<String> = all.iter().map(|p| file_name(p)).collect();
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(wanted.contains(&name), "{name} names no command");
        }
    }
}

#[test]
fn the_verb_first_spellings_print_the_same_help() {
    for (typed, canonical) in [
        ("start relay", "relay start"),
        ("restart forger", "forger restart"),
        ("logs relay", "relay log"),
        ("stop all", "all stop"),
        ("status", "all status"),
        ("relay:start", "relay start"),
    ] {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(help(&words(typed)), help(&words(canonical)), "{typed}");
    }
}

#[test]
fn each_role_names_itself_in_its_verbs_help() {
    for (role, the) in [
        ("relay", "the relay"),
        ("forger", "the forger"),
        ("core", "the core role"),
        ("indexer", "the indexer"),
    ] {
        let group = help(&[role.to_owned()]);
        for line in [
            format!("Stop {the}"),
            format!("Restart {the}"),
            format!("Start {the}"),
            format!("Show {the}'s log"),
        ] {
            assert!(group.contains(&line), "{role}: {line}\n{group}");
        }
    }
    // The forger's run-only flags are not offered on its start.
    let start = help(&["forger".to_owned(), "start".to_owned()]);
    assert!(!start.contains("--never-signed") && !start.contains("--first-start-without-record"));
    let run = help(&["forger".to_owned(), "run".to_owned()]);
    assert!(run.contains("--never-signed") && run.contains("--first-start-without-record"));
}
