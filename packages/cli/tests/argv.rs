//! The colon aliases: `relay:start` is `relay start`, for every command the CLI builds.

use std::ffi::OsString;

use heartwood_cli::argv::rewrite;

fn words(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

/// Every colon spelling of the tree, and the words of each.
const COMMANDS: [&str; 59] = [
    "relay:run",
    "relay:start",
    "relay:stop",
    "relay:restart",
    "relay:status",
    "relay:log",
    "forger:run",
    "forger:start",
    "forger:stop",
    "forger:restart",
    "forger:status",
    "forger:log",
    "core:run",
    "core:start",
    "core:stop",
    "core:restart",
    "core:status",
    "core:log",
    "network:generate",
    "snapshot:rollback",
    "pool:clear",
    "state:clear",
    "doctor:checks",
    "doctor:explain",
    "doctor:mcp",
    "env:get",
    "env:list",
    "env:set",
    "env:paths",
    "config:publish",
    "config:forger",
    "config:node-key",
    "key:new",
    "key:encrypt",
    "key:change-passphrase",
    "key:inspect",
    "service:install",
    "service:uninstall",
    "devnet:init",
    "devnet:start",
    "devnet:stop",
    "devnet:status",
    "devnet:logs",
    "devnet:stop-node",
    "devnet:start-node",
    "devnet:restart-node",
    "devnet:reset",
    "devnet:wait",
    "devnet:env",
    "devnet:run",
    "genesis:ceremony",
    "genesis:request",
    "genesis:attach",
    "genesis:assemble",
    "genesis:verify",
    "genesis:team-lock",
    "genesis:team-lock:build",
    "genesis:team-lock:verify",
    "genesis:team-lock:draft",
];

#[test]
fn every_colon_spelling_of_the_tree_is_split() {
    for command in COMMANDS {
        let spaced = command.replace(':', " ");
        assert_eq!(
            rewrite(words(&format!(
                "heartwood {command} --token node1 --network devnet"
            ))),
            words(&format!(
                "heartwood {spaced} --token node1 --network devnet"
            )),
            "{command}"
        );
    }
}

#[test]
fn other_arguments_are_left_as_they_are() {
    for line in [
        "heartwood relay start --token a:b",
        "heartwood relay:share",
        "heartwood core:begin",
        "heartwood env:show",
        "heartwood top:now",
        "heartwood config:forger:key",
        "heartwood relay:",
        "heartwood :start",
        "heartwood relay:start:now",
        "heartwood --network devnet relay:start",
        "heartwood supervise --role relay",
        "heartwood",
    ] {
        assert_eq!(rewrite(words(line)), words(line), "{line}");
    }
    assert_eq!(rewrite(Vec::new()), Vec::<OsString>::new());
}

#[test]
fn an_argument_that_is_not_utf8_is_kept() {
    use std::os::unix::ffi::OsStringExt;
    let odd = OsString::from_vec(vec![0x72, 0x3a, 0xff]);
    let args = vec!["heartwood".into(), odd.clone(), "relay:start".into()];
    assert_eq!(rewrite(args.clone()), args);
}

#[test]
fn no_daemon_is_daemon_false_up_to_the_end_of_the_flags() {
    let spelled = rewrite(words("heartwood relay:start --network devnet --no-daemon"));
    assert_eq!(
        spelled,
        words("heartwood relay start --network devnet --daemon=false")
    );
    let child = "supervise --role relay -- heartwood relay run --no-daemon";
    assert_eq!(
        rewrite(words(&format!("heartwood {child}"))),
        words(&format!("heartwood {child}"))
    );
}

#[test]
fn a_verb_before_a_role_or_all_is_turned_round() {
    for (typed, canonical) in [
        (
            "heartwood start relay --network devnet",
            "heartwood relay start --network devnet",
        ),
        ("heartwood restart forger -q", "heartwood forger restart -q"),
        (
            "heartwood logs relay --no-follow",
            "heartwood relay log --no-follow",
        ),
        ("heartwood log core", "heartwood core log"),
        ("heartwood run indexer", "heartwood indexer run"),
        (
            "heartwood stop all --token a --token b",
            "heartwood all stop --token a --token b",
        ),
        (
            "heartwood start all --forger",
            "heartwood all start --forger",
        ),
        ("heartwood logs all", "heartwood all log"),
        ("heartwood status", "heartwood all status"),
        ("heartwood status --json", "heartwood all status --json"),
        ("heartwood status all", "heartwood all status"),
        ("heartwood -V", "heartwood version"),
        ("heartwood --version", "heartwood version"),
    ] {
        assert_eq!(rewrite(words(typed)), words(canonical), "{typed}");
    }
}

#[test]
fn words_that_only_look_like_the_aliases_are_left_alone() {
    for line in [
        "heartwood status relay",
        "heartwood stop",
        "heartwood start rely",
        "heartwood run all",
        "heartwood relay status",
        "heartwood -V relay",
        "heartwood devnet status",
        "heartwood devnet logs --follow",
    ] {
        let typed = words(line);
        let expected = match line {
            "heartwood status relay" => words("heartwood relay status"),
            _ => typed.clone(),
        };
        assert_eq!(rewrite(typed), expected, "{line}");
    }
}

#[test]
fn a_verb_with_no_role_is_found_and_a_bare_status_is_not_one() {
    use heartwood_cli::argv::missing_role;
    for verb in ["start", "stop", "restart", "run", "log", "logs"] {
        assert_eq!(
            missing_role(&rewrite(words(&format!("heartwood {verb}")))),
            Some(verb)
        );
        assert_eq!(
            missing_role(&rewrite(words(&format!("heartwood {verb} relay")))),
            None
        );
    }
    assert_eq!(missing_role(&rewrite(words("heartwood status"))), None);
    assert_eq!(
        missing_role(&rewrite(words("heartwood status --json"))),
        None
    );
    assert_eq!(missing_role(&words("heartwood")), None);
    // A word that is no role after any verb, `status` too, names nothing.
    for verb in ["status", "start", "logs"] {
        let line = rewrite(words(&format!("heartwood {verb} foo")));
        assert_eq!(missing_role(&line), Some(verb), "{verb}");
    }
}

#[test]
fn help_is_asked_for_by_either_flag_before_the_end_of_the_flags() {
    use heartwood_cli::argv::asks_help;
    for line in [
        "heartwood start --help",
        "heartwood start -h",
        "heartwood logs --lines 3 -h",
    ] {
        assert!(asks_help(&words(line)), "{line}");
    }
    for line in [
        "heartwood start",
        "heartwood start -- --help",
        "heartwood start --helpful",
    ] {
        assert!(!asks_help(&words(line)), "{line}");
    }
}

#[test]
fn no_daemon_is_kept_as_typed_where_the_command_has_no_daemon_flag() {
    for line in [
        "heartwood relay restart --no-daemon",
        "heartwood relay status --no-daemon",
        "heartwood top --no-daemon",
    ] {
        assert_eq!(rewrite(words(line)), words(line), "{line}");
    }
    assert_eq!(
        rewrite(words("heartwood start relay --no-daemon")),
        words("heartwood relay start --daemon=false")
    );
    assert_eq!(
        rewrite(words("heartwood stop forger --no-daemon")),
        words("heartwood forger stop --daemon=false")
    );
}
