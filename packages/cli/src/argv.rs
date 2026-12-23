//! The aliases of the command tree, rewritten before clap parses the line. Heartwood's tree is
//! `<role> <verb>` (`relay start`, `forger run`, `network generate`); the earlier node's commands
//! were `relay:start`, `forger:run` and so on, and its operators also type the verb first. The shim
//! rewrites the first words only, and only into a command of the tree, so every spelling parses to
//! the same command and a typo still fails:
//!
//! - `<verb> <role>` is `<role> <verb>` (`restart forger` is `forger restart`, `logs relay` is
//!   `relay log`);
//! - `<verb> all` is the hidden `all <verb>` group (`stop all`), and a bare `status` is
//!   `all status`, since looking is always safe;
//! - a first argument of the form `<group>:<command>` is split for every command Heartwood builds;
//! - a lone `-V` or `--version` is `version`, so both print the same line.
//!
//! A bare `start`, `stop`, `restart`, `run` or `log` names nothing it may change, and a verb
//! followed by a word that is no role (`status foo`) names nothing at all: [`missing_role`] finds
//! both, and the caller refuses them as a usage error (or gives the verb's help when it is asked;
//! `help start` is `start --help`). The shim also reads `--no-daemon` (the
//! earlier node's parser negated any boolean flag that way) as `--daemon=false` on the commands that
//! take `--daemon` (a role's `start` and `stop`), up to a `--` that ends the flags; elsewhere it is
//! left as typed, so the error names it. It leaves every other argument as it is.

use std::ffi::OsString;

/// Every command of the tree that has a colon spelling, spaced: the colon spelling of each is
/// the same words joined with `:` (`relay:start`, `config:node-key`). A command of one
/// word (`top`, `version`) has none, and nor has a group that is no command (`relay`).
pub const COMMANDS: [&str; 69] = [
    "relay run",
    "relay start",
    "relay stop",
    "relay restart",
    "relay status",
    "relay log",
    "forger run",
    "forger start",
    "forger confirm-record",
    "forger stop",
    "forger restart",
    "forger status",
    "forger log",
    "core run",
    "core start",
    "core stop",
    "core restart",
    "core status",
    "core log",
    "indexer run",
    "indexer start",
    "indexer stop",
    "indexer restart",
    "indexer status",
    "indexer log",
    "network generate",
    "snapshot rollback",
    "checkpoint show",
    "checkpoint verify",
    "pool clear",
    "state clear",
    "doctor checks",
    "doctor explain",
    "doctor mcp",
    "env get",
    "env list",
    "env set",
    "env paths",
    "config publish",
    "config forger",
    "config node-key",
    "key new",
    "key encrypt",
    "key change-passphrase",
    "key inspect",
    "service install",
    "service uninstall",
    "devnet init",
    "devnet start",
    "devnet stop",
    "devnet status",
    "devnet logs",
    "devnet stop-node",
    "devnet start-node",
    "devnet restart-node",
    "devnet reset",
    "devnet wait",
    "devnet env",
    "devnet run",
    "devnet milestone-append",
    "genesis ceremony",
    "genesis request",
    "genesis attach",
    "genesis assemble",
    "genesis verify",
    "genesis team-lock",
    "genesis team-lock build",
    "genesis team-lock verify",
    "genesis team-lock draft",
];

/// The roles a verb can name.
pub const ROLES: [&str; 4] = ["relay", "forger", "core", "indexer"];

/// The verbs of a role, with `logs` for `log`.
pub const VERBS: [&str; 7] = ["run", "start", "stop", "restart", "status", "log", "logs"];

/// The verbs the `all` group takes (`log all` is there to be refused with a reason).
const ALL_VERBS: [&str; 6] = ["start", "stop", "restart", "status", "log", "logs"];

/// The commands that take `--daemon`, and so read `--no-daemon` as `--daemon=false`.
const DAEMON_VERBS: [&str; 2] = ["start", "stop"];

/// The arguments with the aliases of the first words rewritten (see the module's text) and
/// `--no-daemon` spelled `--daemon=false` where it is a flag of the command; the program name,
/// the first element, is kept.
pub fn rewrite(args: Vec<OsString>) -> Vec<OsString> {
    let mut args = args.into_iter();
    let mut out: Vec<OsString> = args.by_ref().take(1).collect();
    let rest = help_last(args.collect());
    let word = |at: usize| rest.get(at).and_then(|w| w.to_str());
    let (first, second) = (word(0), word(1));
    let verb = |w: &str| if w == "logs" { "log" } else { w }.to_owned();
    let (lead, used): (Vec<String>, usize) = match (first, second) {
        (Some(v), Some(r)) if VERBS.contains(&v) && ROLES.contains(&r) => {
            (vec![r.into(), verb(v)], 2)
        }
        (Some(v), Some("all")) if ALL_VERBS.contains(&v) => (vec!["all".into(), verb(v)], 2),
        (Some("status"), next) if next.is_none_or(|w| w.starts_with('-')) => {
            (vec!["all".into(), "status".into()], 1)
        }
        (Some("-V" | "--version"), None) => (vec!["version".into()], 1),
        (Some(first), _) => match split(first) {
            Some(words) => (words, 1),
            None => (Vec::new(), 0),
        },
        (None, _) => (Vec::new(), 0),
    };
    let daemon_flags = match lead.as_slice() {
        [role, verb] => ROLES.contains(&role.as_str()) && DAEMON_VERBS.contains(&verb.as_str()),
        _ => (first.zip(second))
            .is_some_and(|(r, v)| ROLES.contains(&r) && DAEMON_VERBS.contains(&v)),
    };
    out.extend(lead.into_iter().map(OsString::from));
    let mut flags = true;
    for arg in rest.into_iter().skip(used) {
        flags &= arg != "--";
        out.push(match arg.to_str() {
            Some("--no-daemon") if flags && daemon_flags => "--daemon=false".into(),
            _ => arg,
        });
    }
    out
}

/// `help <verb> [<role>]` as `<verb> [<role>] --help`, which the verb's own help answers; any
/// other line as it is (clap's `help` takes the tree's own groups).
fn help_last(mut rest: Vec<OsString>) -> Vec<OsString> {
    let verb = rest.get(1).and_then(|w| w.to_str());
    if rest.first().is_some_and(|w| w == "help") && verb.is_some_and(|v| VERBS.contains(&v)) {
        rest.remove(0);
        rest.push("--help".into());
    }
    rest
}

/// The verb of a line (as [`rewrite`] gives it, the program first) that names no role: a bare
/// `start`, `stop`, `restart`, `run` or `log`, or any verb before a word that is no role
/// (`status foo`; a bare `status` is already `all status`). Such a line changes nothing until it
/// names what it changes, so the caller refuses it as a usage error.
pub fn missing_role(args: &[OsString]) -> Option<&str> {
    let first = args.get(1)?.to_str()?;
    VERBS.contains(&first).then_some(first)
}

/// Whether `args` (the program first) ask for help (`-h` or `--help`) before a `--`.
pub fn asks_help(args: &[OsString]) -> bool {
    let flags = args.iter().skip(1).take_while(|a| *a != "--");
    flags.into_iter().any(|a| a == "-h" || a == "--help")
}

/// The words of `word` when it is the colon spelling of a command of the tree.
fn split(word: &str) -> Option<Vec<String>> {
    let spaced = word.contains(':').then(|| word.replace(':', " "))?;
    let words = spaced.split(' ').map(str::to_owned).collect();
    COMMANDS.contains(&spaced.as_str()).then_some(words)
}
