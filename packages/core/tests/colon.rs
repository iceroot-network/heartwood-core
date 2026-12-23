//! The colon aliases against the command tree: every command of the tree that has a parent
//! (`relay start`, `config forger private-key`, `env set`, ...) is also spelled with colons
//! (`relay:start`), which parses to the same command as the spaced form, and no colon spelling
//! that the tree lacks is taken for a command. The verb-first spellings (`start relay`,
//! `stop all`, a bare `status`) parse to the same commands too, and the words the rewrite uses
//! never become commands of their own.

use std::ffi::OsString;

use clap::Command;
use heartwood_cli::argv::rewrite;
use heartwood_core::commands::parse;

fn words(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

/// The paths of the visible commands below `command`, each with at least two words, as the words
/// that name it.
fn paths(command: &Command, above: &[String], into: &mut Vec<Vec<String>>) {
    for sub in command.get_subcommands().filter(|s| !s.is_hide_set()) {
        let mut path = above.to_vec();
        path.push(sub.get_name().to_owned());
        if sub.get_name() == "help" {
            continue;
        }
        if path.len() >= 2 {
            into.push(path.clone());
        }
        paths(sub, &path, into);
    }
}

/// The commands below the root: the visible commands of the tree, and the three that `doctor`
/// reads from its own line (`doctor checks`, `doctor explain` and `doctor mcp`).
fn tree() -> Vec<Vec<String>> {
    let mut found = Vec::new();
    paths(&heartwood_core::commands::command(), &[], &mut found);
    for word in ["checks", "explain", "mcp"] {
        found.push(vec!["doctor".to_owned(), word.to_owned()]);
    }
    found
}

#[test]
fn every_command_of_the_tree_has_its_colon_spelling() {
    let found = tree();
    // Thirteen devnet commands exist only when that feature is enabled. The `genesis` group has
    // five commands, and `team-lock` is a group of three of its own. The forger has `confirm-record`
    // beside its run, start and manage commands. The release checkpoint has `show` and `verify`.
    let expected = if cfg!(feature = "devnet") { 69 } else { 56 };
    assert_eq!(found.len(), expected, "{found:?}");
    for path in found {
        let (spaced, colon) = (path.join(" "), path.join(":"));
        assert_eq!(
            rewrite(words(&format!("heartwood {colon} --token node1"))),
            words(&format!("heartwood {spaced} --token node1")),
            "{colon}"
        );
    }
}

#[test]
fn a_colon_spelling_parses_as_its_spaced_form() {
    for path in tree() {
        let flags = ["--token", "node1", "--network", "devnet"].map(OsString::from);
        let build = |first: Vec<String>| {
            let mut args = vec![OsString::from("heartwood")];
            args.extend(first.into_iter().map(OsString::from));
            args.extend(flags.clone());
            parse(args)
        };
        let (spaced, colon) = (build(path.clone()), build(vec![path.join(":")]));
        // A command that needs a flag of its own refuses both alike.
        assert_eq!(
            spaced.as_ref().ok(),
            colon.as_ref().ok(),
            "{}",
            path.join(":")
        );
        assert_eq!(spaced.is_ok(), colon.is_ok(), "{}", path.join(":"));
    }
}

#[test]
fn a_spelling_that_is_no_command_is_left_alone() {
    for line in [
        "heartwood relay:nothing",
        "heartwood env:show",
        "heartwood top:now",
        "heartwood config:forger:key",
        "heartwood a:b:c",
    ] {
        assert_eq!(rewrite(words(line)), words(line), "{line}");
    }
}

/// The words of the command `path` names in the tree, when it exists there.
fn resolves(path: &[&str]) -> bool {
    let mut command = heartwood_core::commands::command();
    for word in path {
        match command.find_subcommand(word) {
            Some(sub) => command = sub.clone(),
            None => return false,
        }
    }
    true
}

#[test]
fn every_colon_spelling_the_shim_knows_is_a_command_of_the_tree() {
    for spaced in heartwood_cli::argv::COMMANDS {
        let path: Vec<&str> = spaced.split(' ').collect();
        if path[0] == "devnet" && !cfg!(feature = "devnet") {
            continue;
        }
        // The doctor reads its three words from its own line.
        if path[0] == "doctor" {
            continue;
        }
        assert!(
            resolves(&path),
            "{spaced} is in the alias table but not in the tree"
        );
    }
}

#[test]
fn the_words_the_shim_rewrites_never_name_a_command_of_their_own() {
    let cli = heartwood_core::commands::command();
    let words = heartwood_cli::argv::VERBS
        .iter()
        .chain(&["all", "logs"])
        .copied();
    for word in words {
        let found = cli.get_subcommands().find(|sub| sub.get_name() == word);
        match word {
            // The group the rewrite targets, hidden.
            "all" => assert!(found.is_some_and(|all| all.is_hide_set())),
            _ => assert!(found.is_none(), "{word} is a top-level command"),
        }
    }
}

#[test]
fn verb_first_role_first_and_colon_spellings_parse_to_one_command() {
    let flag_sets = [
        "",
        "--token node1 --network devnet",
        "--network devnet --quiet",
    ];
    for role in heartwood_cli::argv::ROLES {
        for verb in ["start", "stop", "restart", "status", "log"] {
            for flags in flag_sets {
                if flags.contains("--quiet") && matches!(verb, "status" | "log") {
                    continue;
                }
                let line = |first: &str| parse(words(&format!("heartwood {first} {flags}")));
                let canonical = line(&format!("{role} {verb}")).unwrap();
                for typed in [format!("{verb} {role}"), format!("{role}:{verb}")] {
                    assert_eq!(line(&typed).unwrap(), canonical, "{typed} {flags}");
                }
                if verb == "log" {
                    for typed in [format!("logs {role}"), format!("{role} logs")] {
                        assert_eq!(line(&typed).unwrap(), canonical, "{typed} {flags}");
                    }
                }
            }
        }
        let run = parse(words(&format!("heartwood run {role} --network devnet")));
        let canonical = parse(words(&format!("heartwood {role} run --network devnet")));
        assert_eq!(run.unwrap(), canonical.unwrap());
    }
    for verb in ["start", "stop", "restart", "status"] {
        let typed = parse(words(&format!("heartwood {verb} all --network devnet")));
        let canonical = parse(words(&format!("heartwood all {verb} --network devnet")));
        assert_eq!(typed.unwrap(), canonical.unwrap(), "{verb} all");
    }
    let bare = parse(words("heartwood status --json"));
    assert_eq!(
        bare.unwrap(),
        parse(words("heartwood all status --json")).unwrap()
    );
    assert_eq!(
        parse(words("heartwood -V")).unwrap(),
        parse(words("heartwood version")).unwrap()
    );
}

#[test]
fn a_verb_without_a_role_is_a_usage_error() {
    for verb in ["start", "stop", "restart", "run", "log", "logs"] {
        let error = parse(words(&format!("heartwood {verb}"))).unwrap_err();
        assert_eq!(error.exit_code(), 2, "{verb}");
        let message = error.to_string();
        assert!(message.contains("name a role (relay, forger, core, indexer)"));
        assert_eq!(
            message.contains(" or all"),
            matches!(verb, "start" | "stop" | "restart")
        );
    }
}

#[test]
fn the_camel_case_spellings_are_hidden_aliases_of_the_kebab_case_flags() {
    for (camel, kebab) in [
        ("--networkStart", "--network-start"),
        ("--disableDiscovery", "--disable-discovery"),
        ("--skipDiscovery", "--skip-discovery"),
        (
            "--ignoreMinimumNetworkReach",
            "--ignore-minimum-network-reach",
        ),
        ("--launchMode seed", "--launch-mode seed"),
    ] {
        for role in ["relay", "core"] {
            let line = |flag: &str| {
                parse(words(&format!(
                    "heartwood {role} run --network devnet {flag}"
                )))
            };
            assert_eq!(line(camel).unwrap(), line(kebab).unwrap(), "{role} {camel}");
        }
    }
    for role in ["forger", "core"] {
        let line = |flag: &str| {
            parse(words(&format!(
                "heartwood {role} start --network devnet {flag}"
            )))
        };
        assert_eq!(
            line("--skipPrompts").unwrap(),
            line("--skip-prompts").unwrap()
        );
    }
    let line = |flag: &str| {
        parse(words(&format!(
            "heartwood network generate --network devnet --seed s --out o {flag}"
        )))
    };
    assert_eq!(line("--chainOnly").unwrap(), line("--chain-only").unwrap());
    let line = |flag: &str| {
        parse(words(&format!(
            "heartwood pool clear --network devnet {flag}"
        )))
    };
    assert_eq!(line("--force").unwrap(), line("--yes").unwrap());
    assert_eq!(line("-y").unwrap(), line("--yes").unwrap());
    let help = heartwood_core::commands::command()
        .find_subcommand("relay")
        .and_then(|relay| relay.find_subcommand("run"))
        .unwrap()
        .clone()
        .render_long_help()
        .to_string();
    assert!(help.contains("--network-start") && !help.contains("--networkStart"));
}
