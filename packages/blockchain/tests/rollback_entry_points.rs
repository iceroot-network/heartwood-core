//! The named search of the release for the entry points of the rollbacks of earlier fork handling
//! (docs/finality.md section 7, "Rollbacks of earlier fork handling"): neither the peer-majority
//! rollback nor the random rollback of fork recovery is in the release, on any network. The search
//! walks the source of every crate of the workspace (`packages/*/src`) and fails on any of the
//! names below, and on the file of the fork recovery. The second half of the condition, that no
//! path rolls back below the local finalized height where finality is enforced, is the test of
//! `fin31_floor.rs` for the node's removals and branch switches and of `finality_anchor.rs` for the
//! operator's `snapshot rollback`; the search below names every call that lowers the stored chain,
//! and every mention of the store's rollback by its function's name, so that a new one fails it
//! until it is named with its guard.

use std::fs;
use std::path::{Path, PathBuf};

/// The functions, constants, types, states and events of the deleted rollbacks, matched as whole
/// words.
const NAMES: &[&str] = &[
    "fork_decision",
    "check_for_fork",
    "check_network_health",
    "MAX_ROLLBACK",
    "FORK_LIMIT",
    "fork_take",
    "fork_limit",
    "blocks_to_rollback",
    "ForkPeer",
    "State::Fork",
    "Event::Forked",
];

/// The log lines of the deleted rollback. The doctor's reader of the logs of earlier releases
/// keeps their templates (`packages/cli/src/doctor/`), so that directory is not searched for them.
const LINES: &[&str] = &["Fork detected - rolling back", "of a fork :fork_and_knife:"];

/// The doctor's log reader, which reads lines of earlier releases.
const LOG_READER: &str = "packages/cli/src/doctor/";

/// The files of the rollbacks, which must not exist.
const FILES: &[&str] = &[
    "packages/blockchain/src/fork_recovery.rs",
    "packages/blockchain/src/processor/unchained.rs",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Whether `text` holds `name` with no identifier character on either side.
fn holds_word(text: &str, name: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// The source files of the release: every `src` directory of `packages/*`.
fn release_sources() -> Vec<(String, String)> {
    let root = root();
    let mut files = Vec::new();
    let crates = fs::read_dir(root.join("packages")).expect("the packages directory");
    for entry in crates.flatten() {
        rust_files(&entry.path().join("src"), &mut files);
    }
    assert!(files.len() > 100, "the release's sources were found");
    files
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path).expect("a source file");
            let relative = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            (relative, text)
        })
        .collect()
}

#[test]
fn the_release_holds_no_rollback_entry_point() {
    let mut found = Vec::new();
    for (path, text) in release_sources() {
        for name in NAMES {
            if holds_word(&text, name) {
                found.push(format!("{path}: {name}"));
            }
        }
        if !path.starts_with(LOG_READER) {
            for line in LINES {
                if text.contains(line) {
                    found.push(format!("{path}: {line}"));
                }
            }
        }
    }
    for file in FILES {
        if root().join(file).exists() {
            found.push(format!("{file} exists"));
        }
    }
    assert!(found.is_empty(), "rollback entry points: {found:#?}");
}

#[test]
fn the_search_finds_a_name_as_a_whole_word_only() {
    assert!(holds_word("pub const FORK_LIMIT: u32", "FORK_LIMIT"));
    assert!(holds_word("x.check_for_fork().await", "check_for_fork"));
    assert!(!holds_word("MAX_ROLLBACK_DEPTH", "MAX_ROLLBACK"));
    assert!(!holds_word("refork_take", "fork_take"));
    assert!(holds_word("(State::Fork, Event::Quiet)", "State::Fork"));
    assert!(!holds_word("State::Forked", "State::Fork"));
}

/// The calls that lower the stored chain, each with the files of the release that hold it and how
/// many times, and the guard of each holder. A call in another file, or one more in a named file,
/// fails the search until it is named here with its guard.
const LOWERING: &[(&str, &[(&str, usize)])] = &[
    // The store's deletion of the rows above a height: the store's own rollback (`roll_back`), the
    // write of a reverted block with the store's wrapper of the deletion, and the database's
    // implementation of it.
    (
        "delete_blocks_above",
        &[
            ("packages/blockchain/src/rollback.rs", 1),
            ("packages/blockchain/src/commit.rs", 2),
            ("packages/database/src/store.rs", 1),
        ],
    ),
    // The write of a reverted block: only the revert of the tip.
    (
        "write_reverted",
        &[("packages/blockchain/src/runtime.rs", 1)],
    ),
    // The revert of the tip: the node's removal of blocks (refused below the floor where finality
    // is enforced) and the switch to a branch (judged against the floor by the fork choice).
    (
        "revert_tip",
        &[
            ("packages/blockchain/src/runtime.rs", 1),
            ("packages/blockchain/src/branch.rs", 1),
        ],
    ),
    // The node's removal of blocks: the runtime's job, the demotion's take-back of the pair members
    // at the tip (only those above the floor are counted, and the removal itself refuses below it),
    // and the loopback tests of the core.
    (
        "remove_blocks",
        &[
            ("packages/blockchain/src/runtime.rs", 1),
            ("packages/blockchain/src/demotion.rs", 1),
            ("packages/core/src/app/loopback.rs", 1),
            ("packages/core/src/app/loopback/digest.rs", 1),
            ("packages/core/src/app/loopback/indexer.rs", 1),
        ],
    ),
    // The node's removal of blocks that waits for its answer: no caller in the release (the
    // removal is refused below the floor where finality is enforced).
    ("remove_blocks_blocking", &[]),
    // A reset: the deletion of every row of every table of the database (no caller in the
    // release), the devnet's reset of a node's data directory (feature `devnet`, never in a
    // release build: the store and the anchor file go together, a fresh node) and the timers of
    // the idle limits of the API and of the indexer's edge, which delete nothing (the timer of a
    // connection is set again after progress and when it fires early, J7-10; the edge's also when
    // a write waits for a client that reads nothing).
    (
        "reset",
        &[
            ("packages/core/src/commands/devnet.rs", 2),
            ("packages/api/src/limits.rs", 2),
            ("packages/indexer/src/edge.rs", 3),
        ],
    ),
    // The store's own rollback: the operator's `snapshot rollback` (refused below the finality
    // anchor, `within_anchor`; deleting the file by hand is the documented way below it) and the
    // indexer's catch-up to its index (the indexer keeps no anchor and forges nothing; it warns
    // below the finalized height and syncs again from its relay). A loopback test of the core
    // makes an indexer's store shorter than its index with it. All call it by its module
    // path, no file imports it, and every mention of its name is counted (the tests below).
    (
        "rollback::roll_back",
        &[
            ("packages/core/src/commands/snapshot.rs", 1),
            ("packages/core/src/app/indexer.rs", 1),
            ("packages/core/src/app/loopback/indexer.rs", 1),
        ],
    ),
];

/// The lines of `text` that are not comments and, when `name` is given, do not define a function
/// `name`.
fn code_lines<'a>(text: &'a str, name: &str) -> impl Iterator<Item = &'a str> {
    let definition = (!name.is_empty()).then(|| format!("fn {name}("));
    text.lines().filter(move |line| {
        let line = line.trim_start();
        !line.starts_with("//") && !definition.as_ref().is_some_and(|d| line.contains(d))
    })
}

/// Whether `c` may be part of an identifier.
fn ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The calls of `name` in `text`: `name(` at the start of a line or after any character that is
/// not part of an identifier, on a line that is not a comment and does not define it.
fn calls(text: &str, name: &str) -> usize {
    let call = format!("{name}(");
    code_lines(text, name)
        .map(|line| {
            line.match_indices(&call)
                .filter(|(at, _)| !line[..*at].chars().next_back().is_some_and(ident))
                .count()
        })
        .sum()
}

/// The mentions of `name` as a whole word in `text`, on lines that are not comments and do not
/// define it: a call by any path, an import (on any line of a `use` group), an alias, a function
/// value.
fn mentions(text: &str, name: &str) -> usize {
    code_lines(text, name)
        .map(|line| {
            line.match_indices(name)
                .filter(|(at, _)| {
                    let before = line[..*at].chars().next_back();
                    let after = line[at + name.len()..].chars().next();
                    !before.is_some_and(ident) && !after.is_some_and(ident)
                })
                .count()
        })
        .sum()
}

/// The files of the release that mention the store's rollback `roll_back` by name, and how many
/// times: the operator's command (its own function of that name, called once, and the store's
/// rollback, judged first by `rollback::judge`), the indexer's catch-up (keeps no anchor), a
/// loopback test of the core, and the pool's storage, whose own `roll_back` undoes a pool
/// transaction and lowers no chain.
const ROLL_BACK: &[(&str, usize)] = &[
    ("packages/core/src/commands/snapshot.rs", 2),
    ("packages/core/src/app/indexer.rs", 1),
    ("packages/core/src/app/loopback/indexer.rs", 1),
    ("packages/pool/src/pool.rs", 1),
];

#[test]
fn every_mention_of_the_store_rollback_is_named() {
    let mut found = Vec::new();
    for (path, text) in release_sources() {
        let count = mentions(&text, "roll_back");
        let expected = ROLL_BACK
            .iter()
            .find(|(file, _)| *file == path)
            .map_or(0, |(_, count)| *count);
        if count != expected {
            found.push(format!(
                "{path}: {count} mentions of roll_back, {expected} named"
            ));
        }
    }
    assert!(
        found.is_empty(),
        "mentions of the store rollback: {found:#?}"
    );
}

#[test]
fn every_call_that_lowers_the_stored_chain_is_named_with_its_guard() {
    let sources = release_sources();
    let mut found = Vec::new();
    for (name, named) in LOWERING {
        for (path, text) in &sources {
            let count = calls(text, name);
            let expected = named
                .iter()
                .find(|(file, _)| file == path)
                .map_or(0, |(_, count)| *count);
            if count != expected {
                found.push(format!("{path}: {count} calls of {name}, {expected} named"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "calls that lower the stored chain: {found:#?}"
    );
}

/// The operator's command as it judges a request and deletes only a plan that was judged: the
/// judgement is one call, then the bound of `databaseRollback.maxBlockRewind`, its verdict is the
/// value matched, and the store's rollback is reached only on its `Ok`. Both the operator's request
/// and the offer from the verified release enter `guarded` with the instance's data directory, chain id and genesis hash. The store must match
/// both identifiers. An offer also requires confirmation after judgement and before writing.
const JUDGED: &str = "let guarded = rollback::plan_judged_in(&snapshot, request, current, milestones, roots, chain); \
    let guarded = guarded.and_then(|plan| rollback::within_bound(plan, rewind)); \
    let refused = match guarded { Ok(plan) => {";

/// That judgement as it is written in the rollback module, in its order: the first milestone
/// entry by the start's function, then the plan, then the markers of an owed anchor write, then
/// the anchor.
const ORDER: &str = "let stored = database.milestone_entries().map_err(StoreError::from)?; \
    first_entry(&stored, &entry_rows(milestones))?; \
    let plan = plan_on(database, request, current, milestones)?; \
    let plan = unless_anchor_owed(plan, data)?; \
    if data != stores { unless_anchor_owed(plan, stores)?; } judge(plan, milestones, data, chain) }";

/// The code of the release's file `path` on one line, its comments left out.
fn code_of(path: &str) -> String {
    let sources = release_sources();
    let (_, text) = sources
        .iter()
        .find(|(file, _)| file == path)
        .expect("the source file");
    code_lines(text, "")
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_operator_rollback_compares_the_first_entry_and_judges_the_anchor_before_it_deletes() {
    let code = code_of("packages/core/src/commands/snapshot.rs");
    let judged: Vec<_> = code.match_indices(JUDGED).map(|(at, _)| at).collect();
    assert_eq!(judged.len(), 1, "the judgement as written: {code}");
    assert_eq!(code.matches("rollback::plan_judged_in(").count(), 1);
    assert!(!code.contains("rollback::plan_judged("));
    assert_eq!(code.matches("roll_back_at(").count(), 3);
    assert!(code.contains("let stores = crate::app::generation::selected(data)?; return roll_back_at( (data, &stores), chain, &files.milestones, request, Some((height, &files, &instance.token)), &mut log, offer, );"));
    assert!(code.contains("roll_back_at( (data, data), (chain_id, genesis_hash), milestones, (request, rewind), None, log, offer, )"));
    assert!(
        code.contains("let (data, stores) = roots; let settings = Settings::in_data_dir(stores);")
    );
    assert!(code.contains("let data = &instance.paths.data;"));
    assert!(code.contains("let chain = (files.network.chain_id, files.network.genesis_hash);"));
    assert!(code.contains("guarded(data, chain, &files.milestones, request, &mut log, offer)"));
    assert!(code.contains("guarded(data, chain, milestones, request, log, None)"));
    assert!(code.contains(
        "let Some(genesis) = genesis_hash .filter(|id| meta.is_some_and(|m| m.chain_id == chain_id && m.genesis_id == *id)) else {"
    ));
    assert!(code.contains("let chain = (chain_id, genesis);"));
    // The command makes no plan and no judgement of its own beside it.
    for apart in [
        "rollback::plan_on(",
        "rollback::plan(",
        "rollback::unless_anchor_owed(",
        "rollback::judge(",
        "within_anchor",
    ] {
        assert!(!code.contains(apart), "{apart}");
    }
    let deleted: Vec<_> = code.match_indices("rollback::roll_back(").collect();
    assert_eq!(deleted.len(), 1);
    let writer = code.find("ChainStore::open(&settings)").expect("writer");
    let read = code
        .find("Reader::for_recovery(&settings)")
        .expect("reader");
    let consent = code
        .find("if input.confirm(&question) != Some(true) { return Err(")
        .expect("declining the offer must stop the rollback");
    assert!(code.contains("if let Some(input) = offer {"));
    assert!(read < judged[0] && judged[0] + JUDGED.len() <= consent);
    assert!(consent < writer && writer < deleted[0].0);
    let selected_read = code
        .find("Reader::open_sealing(&settings, height)")
        .unwrap();
    let selected_write = code
        .find("ChainStore::open_sealing(&settings, height)")
        .unwrap();
    let checked = code
        .find("restore::check_before_clear(db, &rules, &pin, &bytes)")
        .unwrap();
    let debt = code.find("generation::no_debt(data, stores)?").unwrap();
    let anchor = code
        .find("generation::check_anchor(data, chain_id, &pin.genesis_hash, db, floor)?")
        .unwrap();
    assert!(selected_read < judged[0] && consent < selected_write && selected_write < checked);
    assert!(checked < debt && debt < anchor && anchor < deleted[0].0);
    // The judgement itself, and the start, which makes the same check by the same function.
    let judgement = code_of("packages/blockchain/src/rollback.rs");
    assert!(
        judgement.contains(
            "plan_judged_in(database, request, current, milestones, (data, data), chain)"
        )
    );
    assert_eq!(judgement.matches(ORDER).count(), 1, "{judgement}");
    let start = code_of("packages/blockchain/src/restore.rs");
    assert_eq!(start.matches("first_entry(stored, configured)").count(), 1);
    assert_eq!(
        start.matches("check_first(&stored, &configured)?").count(),
        1
    );
    assert_eq!(start.matches("check_first(").count(), 3);
}

#[test]
fn a_call_is_counted_and_a_definition_or_a_comment_is_not() {
    assert_eq!(
        calls(
            "    writer.delete_blocks_above(plan.target)?;",
            "delete_blocks_above"
        ),
        1
    );
    assert_eq!(
        calls("match revert_tip(state, &mut chunk)", "revert_tip"),
        1
    );
    assert_eq!(calls("pub(crate) fn revert_tip(", "revert_tip"), 0);
    assert_eq!(calls("    /// `x.remove_blocks(1)`", "remove_blocks"), 0);
    assert_eq!(
        calls(
            "rollback::roll_back(&mut store, &plan)",
            "rollback::roll_back"
        ),
        1
    );
    assert_eq!(calls("self.storage.roll_back()", "rollback::roll_back"), 0);
    assert_eq!(calls("{reset(x)}", "reset"), 1);
    assert_eq!(calls("node.remove_blocks_blocking(2)", "remove_blocks"), 0);
    assert_eq!(
        calls("node.remove_blocks_blocking(2)", "remove_blocks_blocking"),
        1
    );
    assert_eq!(calls("self.timer_reset(x)", "reset"), 0);
}

#[test]
fn a_mention_is_counted_by_any_path_import_or_alias() {
    let grouped =
        "use heartwood_blockchain::rollback::{\n    roll_back,\n};\nroll_back(store, plan)?;";
    assert_eq!(mentions(grouped, "roll_back"), 2);
    assert_eq!(mentions("    rb::roll_back(store, plan)", "roll_back"), 1);
    assert_eq!(mentions("let undo = rollback::roll_back;", "roll_back"), 1);
    assert_eq!(mentions("pub fn roll_back(store: &mut S)", "roll_back"), 0);
    assert_eq!(mentions("    /// `roll_back` deletes", "roll_back"), 0);
    assert_eq!(mentions("fn roll_back_twice() -> RollBack", "roll_back"), 0);
}

/// The `use` statements of `text`, each on one line with its spaces collapsed.
fn use_statements(text: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut open: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let starts = trimmed.starts_with("use ")
            || trimmed.starts_with("pub use ")
            || (trimmed.starts_with("pub(") && trimmed.contains(") use "));
        if open.is_none() && starts {
            open = Some(String::new());
        }
        if let Some(statement) = open.as_mut() {
            statement.push(' ');
            statement.push_str(trimmed);
            if trimmed.contains(';') {
                let collapsed = statement.split_whitespace().collect::<Vec<_>>().join(" ");
                statements.push(collapsed.replace("{ ", "{").replace(" }", "}"));
                open = None;
            }
        }
    }
    statements
}

/// Whether a `use` statement imports the store's rollback, renames the rollback module or imports
/// all of it.
fn imports_the_rollback(statement: &str) -> bool {
    holds_word(statement, "roll_back")
        || statement.contains("rollback as ")
        || statement.contains("rollback::*")
}

#[test]
fn a_use_statement_is_read_whole() {
    let text = "use heartwood_blockchain::rollback::{\n    roll_back,\n};\nuse std::fs;";
    let statements = use_statements(text);
    assert_eq!(
        statements,
        vec![
            "use heartwood_blockchain::rollback::{roll_back,};".to_owned(),
            "use std::fs;".to_owned()
        ]
    );
    assert!(imports_the_rollback(&statements[0]));
    assert!(!imports_the_rollback(&statements[1]));
    for statement in [
        "use heartwood_blockchain::rollback as rb;",
        "use heartwood_blockchain::{ChainStore, rollback as rb};",
        "use heartwood_blockchain::rollback::*;",
    ] {
        assert!(imports_the_rollback(statement), "{statement}");
    }
    for statement in [
        "use heartwood_blockchain::rollback;",
        "pub use crate::rollback::{RollbackPlan, RollbackRefusal, Rolled};",
    ] {
        assert!(!imports_the_rollback(statement), "{statement}");
    }
}

#[test]
fn the_store_rollback_is_imported_by_no_file() {
    let imports: Vec<String> = release_sources()
        .into_iter()
        .flat_map(|(path, text)| {
            use_statements(&text)
                .into_iter()
                .filter(|statement| imports_the_rollback(statement))
                .map(|statement| format!("{path}: {statement}"))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(imports.is_empty(), "{imports:#?}");
}
