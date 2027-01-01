//! The restart of `heartwood update` ([`heartwood_cli::update_run`]) over a recording fake of the
//! process operations and of the replacement: the order (stop forger, indexer, relay; replace;
//! start relay, check its file, wait for sync; start indexer, forger), a failed stop before the
//! replacement, a sync that does not come, the rollback when the relay does not run the new file,
//! the roles chosen; and, on real processes, the check of the file a process runs and the processes
//! that use a file.

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_cli::lifecycle::{Known, Lifecycle, Step, plan_start};
use heartwood_cli::process::Stopped;
use heartwood_cli::seams::{Instance, Role, StatusRow, SupervisedStatus};
use heartwood_cli::supervisor::manager::Scope;
use heartwood_cli::systemctl::{UnitNode, unit_wants};
use heartwood_cli::update_run::{
    Mark, Restart, UpdateOps, check_program, chosen_by, chosen_noted, chosen_older, exec_start,
    execute, forger_start_command, plan, started_after, unit_exec_start, users_of,
};

mod roles_on_disk;
use roles_on_disk::Token;

fn instance(token: &str, role: Role) -> Instance {
    let flags = InstanceFlags {
        token: Some(token.into()),
        network: Some("devnet".into()),
    };
    let home = Path::new("/srv/test-home");
    resolve(role, &flags, &|_| None, home, home).unwrap()
}

fn known(token: &str, role: Role, running: bool) -> Known {
    Known {
        instance: instance(token, role),
        running,
        started_at_ms: Some(1),
        standing: true,
        holds: Vec::new(),
    }
}

/// The calls the fake was asked for, in order, and what it answers.
#[derive(Default)]
struct Fake {
    calls: RefCell<Vec<String>>,
    /// Whether a relay reads as synced.
    synced: bool,
    no_api: bool,
    unit_scope: Option<Scope>,
    /// The role whose stop fails.
    stop_fails: Option<&'static str>,
    /// The role whose start check fails.
    check_fails: Option<&'static str>,
    /// The role whose start fails.
    start_fails: Option<&'static str>,
    restore_fails: Option<&'static str>,
    raced: Option<&'static str>,
    /// The role that does not run the new file (until the old one is back).
    wrong_file: Option<&'static str>,
    /// The roles found stopped already at their stop (stopped by another hand since the plan).
    already: &'static [&'static str],
    /// Whether the replacement fails.
    swap_fails: bool,
    incompatible: bool,
    /// Whether the previous binary is in place again.
    swapped_back: Cell<bool>,
    /// The role whose supervisor gives up on it on the new binary, after its start.
    gives_up: Option<&'static str>,
    /// The role whose supervisor still starts it again and again after a failed start.
    still_starting: Option<&'static str>,
}

impl Fake {
    fn log(&self, call: String) {
        self.calls.borrow_mut().push(call);
    }

    fn is(&self, which: Option<&str>, instance: &Instance) -> bool {
        which.is_some_and(|name| instance.name().ends_with(name))
    }

    /// The calls, without the start checks.
    fn acts(&self) -> Vec<String> {
        let calls = self.calls.borrow();
        let acts = calls.iter().filter(|c| !c.starts_with("check "));
        acts.cloned().collect()
    }
}

impl Lifecycle for Fake {
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError> {
        self.log(format!("check {}", instance.name()));
        match self.is(self.check_fails, instance) {
            true => Err(ProcessError::Refused {
                name: instance.name(),
                reason: "sealed keys and no passphrase file".into(),
            }),
            false => Ok(()),
        }
    }

    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError> {
        self.log(format!("stop {}", instance.name()));
        if self.is(self.stop_fails, instance) {
            let (name, seconds) = (instance.name(), 35);
            return Err(ProcessError::Timeout { name, seconds });
        }
        match self.already.iter().any(|r| self.is(Some(r), instance)) {
            true => Ok(Stopped::Already),
            false => Ok(Stopped::Now),
        }
    }

    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        self.log(format!("start {}", instance.name()));
        if self.is(self.raced, instance) {
            return Err(ProcessError::AlreadyRunning {
                name: instance.name(),
            });
        }
        let failure = if self.swapped_back.get() {
            self.restore_fails
        } else {
            self.start_fails
        };
        if self.is(failure, instance) {
            let reason = "it exited at its start: store schema 5, this binary reads 4".into();
            return Err(ProcessError::Refused {
                name: instance.name(),
                reason,
            });
        }
        Ok(StatusRow {
            pid: Some(42),
            name: instance.name(),
            version: "0.1.0".into(),
            status: SupervisedStatus::Online,
            uptime: None,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        })
    }

    fn synced(&self, instance: &Instance) -> Result<bool, String> {
        self.log(format!("synced? {}", instance.name()));
        match self.synced && self.given_up(instance).is_none() {
            true => Ok(true),
            false => Err("no API answer".into()),
        }
    }

    fn pause(&self, _: Duration) {}

    fn given_up(&self, instance: &Instance) -> Option<String> {
        let why = "it exited at its start (exit status: 1): the P2P server cannot listen";
        (self.is(self.gives_up, instance) && !self.swapped_back.get())
            .then(|| format!("{}: {why}", instance.name()))
    }

    fn sync_unreadable(&self, _: &Instance) -> Option<String> {
        self.no_api
            .then(|| "it serves no API to read its sync from".to_owned())
    }

    fn still_starting(&self, instance: &Instance) -> bool {
        self.is(self.still_starting, instance)
    }

    fn how(&self, _: &Instance) -> &'static str {
        match self.unit_scope {
            Some(_) => "systemd",
            None => "supervisor",
        }
    }
}

impl UpdateOps for Fake {
    fn roles(&self) -> &dyn Lifecycle {
        self
    }

    fn binary_rollback_safe(&self) -> bool {
        !self.incompatible
    }
    fn forger_start_command(&self, instance: &Instance) -> String {
        let unit = self.unit_scope.map(|scope| UnitNode {
            unit: format!("{}.service", instance.name()),
            scope,
            file: None,
            enabled: None,
        });
        forger_start_command(
            instance,
            unit.as_ref(),
            Some(Path::new("/srv/op/pass file")),
        )
    }

    fn swap(&self) -> Result<(), String> {
        self.log("swap".into());
        match self.swap_fails {
            true => Err("No space left on device".into()),
            false => Ok(()),
        }
    }

    fn swap_back(&self) -> Result<(), String> {
        self.log("swap back".into());
        self.swapped_back.set(true);
        Ok(())
    }

    fn runs_target(&self, instance: &Instance, _: Option<u32>) -> Result<(), String> {
        self.log(format!("exe? {}", instance.name()));
        match self.is(self.wrong_file, instance) && !self.swapped_back.get() {
            true => Err("its process 42 runs /srv/op/bin/heartwood (deleted)".into()),
            false => Ok(()),
        }
    }
}

const SYNC: Duration = Duration::from_millis(50);

fn run(steps: &[Step], fake: &Fake) -> (Result<(), String>, Vec<String>) {
    let mut lines = Vec::new();
    let done = execute(steps, fake, SYNC, &mut |l| lines.push(l));
    (done.map_err(|e| e.to_string()), lines)
}

fn relay_and_forger() -> Vec<Known> {
    vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, true),
    ]
}

fn chosen(known: &[Known], restart: &Restart) -> Vec<Known> {
    heartwood_cli::update_run::chosen(known, restart).unwrap()
}

fn all() -> Restart {
    Restart {
        all: true,
        roles: vec![],
    }
}

#[test]
fn the_restart_stops_the_forger_first_replaces_then_starts_the_relay_waits_and_starts_the_forger() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    assert_eq!(done, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop heartwood-devnet-relay",
            "swap",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
    assert!(lines.contains(&"synced: heartwood-devnet-relay".to_owned()));
    assert!(lines.contains(&"started heartwood-devnet-forger (pid 42, supervisor)".to_owned()));
}

#[test]
fn an_interactive_yes_only_restarts_the_named_instance_of_a_role() {
    let roles = [
        known("east", Role::Relay, true),
        known("west", Role::Relay, true),
        known("idle", Role::Relay, false),
    ];
    for answer in ["east", "west"] {
        let mut questions = Vec::new();
        let picked = chosen_by(&roles, |i| {
            questions.push(i.name());
            i.token == answer
        });
        assert_eq!(questions, ["east-devnet-relay", "west-devnet-relay"]);
        let name = format!("{answer}-devnet-relay");
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].instance.name(), name);
        let fake = Fake::default();
        assert_eq!(run(&plan(&roles, &picked), &fake).0, Ok(()));
        assert_eq!(
            fake.acts(),
            [
                format!("stop {name}"),
                "swap".to_owned(),
                format!("start {name}"),
                format!("exe? {name}"),
            ]
        );
    }
}

#[test]
fn several_tokens_stop_forgers_then_indexers_then_relays_and_start_in_reverse() {
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, true),
        known("indexer", Role::Indexer, true),
        known("indexer", Role::Relay, false),
    ];
    let steps = plan(&roles, &chosen(&roles, &all()));
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop indexer-devnet-indexer",
            "stop heartwood-devnet-relay",
            "swap",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start indexer-devnet-indexer",
            "exe? indexer-devnet-indexer",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
}

#[test]
fn a_core_alone_is_stopped_replaced_and_started_with_no_wait() {
    let core = [known("heartwood", Role::Core, true)];
    let steps = plan(&core, &chosen(&core, &all()));
    let fake = Fake::default();
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-core",
            "swap",
            "start heartwood-devnet-core",
            "exe? heartwood-devnet-core",
        ]
    );
}

#[test]
fn a_stopped_forger_starts_only_with_explicit_restart_and_after_sync() {
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, false),
    ];
    let steps = plan(&roles, &chosen(&roles, &all()));
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert!(!fake.acts().contains(&"stop heartwood-devnet-forger".into()));
    assert!(fake.acts().windows(2).any(|w| w
        == [
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger"
        ]));
    assert_eq!(chosen(&roles, &only(Role::Relay)), roles[..1]);
    // Only the indexer chosen: the running relay and forger are not touched.
    let mut roles = relay_and_forger();
    roles.push(known("heartwood", Role::Indexer, true));
    let indexer_only = Restart {
        all: false,
        roles: vec![Role::Indexer],
    };
    let steps = plan(&roles, &chosen(&roles, &indexer_only));
    let fake = Fake::default();
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-indexer",
            "swap",
            "start heartwood-devnet-indexer",
            "exe? heartwood-devnet-indexer",
        ]
    );
    // Nothing chosen: only the replacement.
    let none = chosen(&relay_and_forger(), &Restart::default());
    assert!(none.is_empty());
    let fake = Fake::default();
    assert_eq!(run(&plan(&relay_and_forger(), &none), &fake).0, Ok(()));
    assert_eq!(fake.acts(), ["swap"]);
}

#[test]
fn an_explicit_restart_starts_the_stopped_indexer_that_ran_after_its_relay() {
    let mut roles = vec![
        known("heartwood", Role::Relay, false),
        known("heartwood", Role::Indexer, false),
    ];
    roles[1].started_at_ms = Some(2);
    assert_eq!(chosen(&roles, &all()), roles[1..]);
    let fake = Fake::default();
    let steps = plan(&roles, &chosen(&roles, &all()));
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "swap",
            "start heartwood-devnet-indexer",
            "exe? heartwood-devnet-indexer"
        ]
    );
}

fn only(role: Role) -> Restart {
    Restart {
        all: false,
        roles: vec![role],
    }
}

#[test]
fn a_relay_or_core_restart_takes_its_running_forger_stopped_first_and_started_after_its_sync() {
    for chain in [Role::Relay, Role::Core] {
        let roles = vec![
            known("heartwood", chain, true),
            known("heartwood", Role::Forger, true),
            // Another node's forger stays: it does not use this relay.
            known("other", Role::Forger, true),
        ];
        let picked = chosen(&roles, &only(chain));
        let names: Vec<String> = picked.iter().map(|k| k.instance.name()).collect();
        let (c, f) = (
            format!("heartwood-devnet-{chain}"),
            "heartwood-devnet-forger",
        );
        assert_eq!(names, [c.as_str(), f]);
        let fake = Fake {
            synced: true,
            ..Fake::default()
        };
        assert_eq!(run(&plan(&roles, &picked), &fake).0, Ok(()));
        let (stop, start) = (format!("stop {c}"), format!("start {c}"));
        let (exe, synced) = (format!("exe? {c}"), format!("synced? {c}"));
        assert_eq!(
            fake.acts(),
            [
                "stop heartwood-devnet-forger",
                stop.as_str(),
                "swap",
                start.as_str(),
                exe.as_str(),
                synced.as_str(),
                "start heartwood-devnet-forger",
                "exe? heartwood-devnet-forger",
            ]
        );
    }
    // A forger that does not run is not taken along, and never started.
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, false),
    ];
    let picked = chosen(&roles, &only(Role::Relay));
    assert_eq!(picked.len(), 1);
    let fake = Fake::default();
    assert_eq!(run(&plan(&roles, &picked), &fake).0, Ok(()));
    assert!(!fake.acts().iter().any(|c| c.contains("forger")));
}

#[test]
fn a_forger_restarted_alone_starts_only_after_its_running_relay_is_synced() {
    let picked = chosen(&relay_and_forger(), &only(Role::Forger));
    assert_eq!(picked.len(), 1);
    let steps = plan(&relay_and_forger(), &picked);
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "swap",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
    // The relay does not sync: the forger is left stopped and the relay is never touched.
    let fake = Fake::default();
    let (done, _) = run(&steps, &fake);
    let reason = done.unwrap_err();
    assert!(reason.contains("not synced"), "{reason}");
    assert!(!fake.acts().iter().any(|c| c.starts_with("start ")));
    assert!(
        !fake
            .acts()
            .iter()
            .any(|c| c.contains("stop heartwood-devnet-relay"))
    );
    // A forger whose relay does not run here (a forger-only machine) waits for no sync.
    let roles = vec![
        known("heartwood", Role::Relay, false),
        known("heartwood", Role::Forger, true),
    ];
    let fake = Fake::default();
    let steps = plan(&roles, &chosen(&roles, &only(Role::Forger)));
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert!(!fake.acts().iter().any(|c| c.starts_with("synced?")));
}

#[test]
fn a_failed_start_check_refuses_before_anything_is_stopped() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        check_fails: Some("forger"),
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("nothing was stopped or replaced"), "{error}");
    assert!(fake.acts().is_empty(), "{:?}", fake.acts());
}

#[test]
fn a_stop_that_times_out_ends_the_run_before_the_replacement() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        stop_fails: Some("relay"),
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("the binary was not replaced"), "{error}");
    assert!(
        error.contains("left stopped: heartwood-devnet-forger"),
        "{error}"
    );
    assert!(!fake.acts().contains(&"swap".to_owned()));
    assert!(!fake.acts().iter().any(|c| c.starts_with("start ")));
}

#[test]
fn a_sync_that_does_not_come_leaves_the_forger_stopped_and_fails() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake::default();
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("not synced after"), "{error}");
    assert!(
        error.contains("left stopped: heartwood-devnet-forger"),
        "{error}"
    );
    assert!(
        !fake
            .acts()
            .contains(&"start heartwood-devnet-forger".to_owned())
    );
    assert!(!fake.acts().contains(&"swap back".to_owned()));
    assert!(error.ends_with("Once its relay is synced, start the forger with `heartwood forger start --token heartwood --network devnet --passphrase-file '/srv/op/pass file'`."), "{error}");

    for (scope, command) in [
        (
            Scope::User,
            "systemctl --user start heartwood-devnet-forger.service",
        ),
        (
            Scope::System,
            "systemctl start heartwood-devnet-forger.service",
        ),
    ] {
        let fake = Fake {
            unit_scope: Some(scope),
            ..Fake::default()
        };
        let error = run(&steps, &fake).0.unwrap_err();
        assert!(
            error.ends_with(&format!("start the forger with `{command}`.")),
            "{error}"
        );
    }
}

#[test]
fn a_relay_with_no_api_refuses_a_forger_restart_before_stopping_or_swapping() {
    let known = relay_and_forger();
    for choice in [all(), only(Role::Forger)] {
        let steps = plan(&known, &chosen(&known, &choice));
        let fake = Fake {
            no_api: true,
            ..Fake::default()
        };
        let (done, _) = run(&steps, &fake);
        let error = done.unwrap_err();
        assert!(
            error.contains("heartwood-devnet-relay: it serves no API"),
            "{error}"
        );
        assert!(error.contains("heartwood update --no-restart"), "{error}");
        assert!(!error.contains("left stopped:"), "{error}");
        assert!(fake.acts().is_empty(), "{:?}", fake.acts());
    }

    let relay = &known[..1];
    let steps = plan(relay, &chosen(relay, &all()));
    let fake = Fake {
        no_api: true,
        ..Fake::default()
    };
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert!(fake.acts().contains(&"swap".to_owned()));
}

#[test]
fn a_relay_that_does_not_run_the_new_file_is_rolled_back_and_its_forger_waits_for_its_sync() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        synced: true,
        wrong_file: Some("relay"),
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(
        error.contains("rolled back to the previous binary"),
        "{error}"
    );
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop heartwood-devnet-relay",
            "swap",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "stop heartwood-devnet-relay",
            "swap back",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
    assert!(lines.contains(&"put the previous binary back".to_owned()));
}

/// A relay that came up on the new binary and that its supervisor then gave up on during the wait
/// for its sync failed its start: the update is undone, and the relay and its forger run on the
/// earlier binary again, the forger after the relay's sync.
#[test]
fn a_relay_given_up_during_the_sync_wait_is_rolled_back_and_both_roles_start_again() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        synced: true,
        gives_up: Some("relay"),
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(
        error.contains("heartwood-devnet-relay: it exited at its start (exit status: 1)"),
        "{error}"
    );
    assert!(
        error.contains("rolled back to the previous binary"),
        "{error}"
    );
    assert!(!error.contains("not synced"), "{error}");
    assert!(!error.contains("left stopped"), "{error}");
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop heartwood-devnet-relay",
            "swap",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "stop heartwood-devnet-relay",
            "swap back",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
    assert!(lines.contains(&"put the previous binary back".to_owned()));
}

#[test]
fn a_relay_that_fails_to_start_is_rolled_back_and_no_forger_starts_without_its_sync() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        start_fails: Some("relay"),
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("store schema 5"), "{error}");
    assert!(error.contains("after the rollback"), "{error}");
    assert!(error.contains("not synced after"), "{error}");
    assert!(
        error.contains("left stopped: heartwood-devnet-forger"),
        "{error}"
    );
    let acts = fake.acts();
    assert!(acts.contains(&"swap back".to_owned()), "{acts:?}");
    assert!(!acts.contains(&"start heartwood-devnet-forger".to_owned()));
}

#[test]
fn a_forger_stopped_by_another_hand_after_the_plan_is_never_started() {
    // The plan was made while the forger ran; before its stop, the operator stopped it (moved it
    // to another machine). Whether the relay is chosen with it or the forger alone, and whether
    // the relay comes up, rolls back or the replacement fails, the forger is not started.
    let alone = vec![known("heartwood", Role::Forger, true)];
    let forger_alone = plan(&relay_and_forger(), &chosen(&alone, &only(Role::Forger)));
    let with_relay = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    for steps in [forger_alone, with_relay] {
        let fakes = [
            Fake::default(),
            Fake {
                wrong_file: Some("relay"),
                ..Fake::default()
            },
            Fake {
                swap_fails: true,
                ..Fake::default()
            },
        ];
        for mut fake in fakes {
            fake.synced = true;
            fake.already = &["forger"];
            let (_, lines) = run(&steps, &fake);
            let acts = fake.acts();
            assert!(acts.contains(&"stop heartwood-devnet-forger".to_owned()));
            assert!(
                !acts.contains(&"start heartwood-devnet-forger".to_owned()),
                "{acts:?}"
            );
            let line =
                "not started: heartwood-devnet-forger was stopped before this run stopped it";
            assert!(lines.contains(&line.to_owned()), "{lines:?}");
        }
    }
}

#[test]
fn a_relay_stopped_by_another_hand_is_not_started_and_its_forger_stays_stopped() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        synced: true,
        already: &["relay"],
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(
        error.contains("relay was stopped before this run"),
        "{error}"
    );
    assert!(
        error.contains("left stopped: heartwood-devnet-forger"),
        "{error}"
    );
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop heartwood-devnet-relay",
            "swap",
        ]
    );
}

#[test]
fn a_failed_replacement_starts_the_stopped_roles_again_on_the_old_binary() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    let fake = Fake {
        synced: true,
        swap_fails: true,
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("the binary was not replaced"), "{error}");
    assert!(
        fake.acts()
            .contains(&"start heartwood-devnet-forger".to_owned())
    );
}

#[test]
fn the_exec_start_line_is_read_back_as_service_install_writes_it() {
    let unit = "[Service]\nType=exec\nExecStart=/srv/op/bin/heartwood relay run --token=heartwood \"--network=a b\" --passphrase-file \"/k/100%%$$\\\"x\"\nRestart=always\n";
    let argv = exec_start(unit).unwrap();
    assert_eq!(
        argv,
        [
            "/srv/op/bin/heartwood",
            "relay",
            "run",
            "--token=heartwood",
            "--network=a b",
            "--passphrase-file",
            "/k/100%$\"x",
        ]
    );
    assert_eq!(exec_start("[Service]\nType=exec\n"), None);
}

#[test]
fn a_drop_in_exec_start_is_the_one_read_and_an_empty_one_clears_the_lines_before_it() {
    let dir = Scratch::new("drop-in");
    let file = dir.0.join("heartwood-devnet-relay.service");
    let unit = "[Service]\nType=exec\nExecStart=/srv/bin/heartwood relay run\n";
    fs::write(&file, unit).unwrap();
    assert_eq!(
        unit_exec_start(&file, &[]).unwrap(),
        ["/srv/bin/heartwood", "relay", "run"]
    );
    // `systemctl edit` writes its drop-in beside the unit file: systemd runs its line.
    let beside = dir.0.join("heartwood-devnet-relay.service.d");
    fs::create_dir(&beside).unwrap();
    let reset = "[Service]\nExecStart=\nExecStart=/opt/old/heartwood relay run\n";
    fs::write(beside.join("override.conf"), reset).unwrap();
    assert_eq!(
        unit_exec_start(&file, &[]).unwrap(),
        ["/opt/old/heartwood", "relay", "run"]
    );
    // A drop-in systemd lists from another directory is read in the order of the names.
    let other = dir.0.join("run");
    fs::create_dir(&other).unwrap();
    let later = "[Service]\nExecStart=\nExecStart=/run/bin/heartwood relay run\n";
    fs::write(other.join("zz.conf"), later).unwrap();
    let listed = [other.join("zz.conf"), beside.join("override.conf")];
    assert_eq!(
        unit_exec_start(&file, &listed).unwrap()[0],
        "/run/bin/heartwood"
    );
    // A second line without the empty one first is not one command: refused.
    let added = "[Service]\nExecStart=/opt/old/heartwood relay run\n";
    fs::write(beside.join("override.conf"), added).unwrap();
    let error = unit_exec_start(&file, &[]).unwrap_err();
    assert!(error.contains("more than one ExecStart"), "{error}");
    // Only an empty line left: no command.
    fs::write(beside.join("override.conf"), "[Service]\nExecStart=\n").unwrap();
    let error = unit_exec_start(&file, &[]).unwrap_err();
    assert!(error.contains("no ExecStart"), "{error}");
}

#[test]
fn the_wants_lines_are_read_from_the_unit_file_and_its_drop_ins() {
    let dir = Scratch::new("drop-in-wants");
    let file = dir.0.join("heartwood-devnet-forger.service");
    let unit = "[Unit]\nWants=a-devnet-relay.service\n\n[Service]\nExecStart=/srv/bin/heartwood forger run\n";
    fs::write(&file, unit).unwrap();
    assert_eq!(unit_wants(&file, &[]), ["a-devnet-relay.service"]);
    // A drop-in beside the file adds to the list; an empty `Wants=` does not clear a dependency.
    let beside = dir.0.join("heartwood-devnet-forger.service.d");
    fs::create_dir(&beside).unwrap();
    let added = "[Unit]\nWants=\nWants=b-devnet-relay.service\n";
    fs::write(beside.join("override.conf"), added).unwrap();
    // One systemd lists from another directory, in the order of the names; a target is no service.
    let other = dir.0.join("run");
    fs::create_dir(&other).unwrap();
    let listed = "[Unit]\nWants=c-devnet-relay.service network-online.target\n";
    fs::write(other.join("zz.conf"), listed).unwrap();
    assert_eq!(
        unit_wants(&file, &[other.join("zz.conf")]),
        [
            "a-devnet-relay.service",
            "b-devnet-relay.service",
            "c-devnet-relay.service"
        ]
    );
}

#[test]
fn a_unit_folded_with_tab_indented_lines_reads_as_the_same_unit_folded_with_spaces() {
    let dir = Scratch::new("unit-tabs");
    let file = dir.0.join("heartwood-devnet-relay.service");
    let run = [
        "/srv/bin/heartwood",
        "relay",
        "run",
        "--token",
        "t",
        "--network",
        "devnet",
    ];
    let spaces =
        "ExecStart=/srv/bin/heartwood relay run \\\n    --token t \\\n    --network devnet";
    for spelling in [
        spaces.to_owned(),
        spaces.replace("    ", "\t"),
        "ExecStart=/srv/bin/heartwood\trelay run\t\t--token t --network devnet".to_owned(),
    ] {
        fs::write(&file, format!("[Service]\n{spelling}\n")).unwrap();
        let read = unit_exec_start(&file, &[]);
        assert_eq!(read, Ok(run.map(String::from).to_vec()), "{spelling:?}");
    }
}

#[test]
fn unit_lines_are_read_as_systemd_reads_them_spaces_around_the_equals_and_folded_lines() {
    let dir = Scratch::new("unit-spellings");
    let file = dir.0.join("heartwood-devnet-relay.service");
    let run = ["/srv/bin/heartwood", "relay", "run", "--network", "devnet"];
    // One command, spelled seven ways: each is the same line to systemd.
    let spellings = [
        "ExecStart=/srv/bin/heartwood relay run --network devnet",
        "ExecStart = /srv/bin/heartwood relay run --network devnet",
        "  ExecStart\t=\t/srv/bin/heartwood relay run --network devnet  ",
        "ExecStart=/srv/bin/heartwood relay \\\n  run --network devnet",
        "ExecStart=/srv/bin/heartwood \\\nrelay \\\nrun --network devnet",
        "ExecStart=/srv/bin/heartwood relay \\\n# a comment inside the fold\nrun --network devnet",
        "# a comment that ends in a backslash \\\nExecStart=/srv/bin/heartwood relay run --network devnet",
    ];
    for spelling in spellings {
        fs::write(&file, format!("[Service]\nType=exec\n{spelling}\n")).unwrap();
        let read = unit_exec_start(&file, &[]);
        assert_eq!(read, Ok(run.map(String::from).to_vec()), "{spelling:?}");
    }
    // A drop-in with spaces around the `=` replaces the command: the old file is seen.
    fs::write(&file, format!("[Service]\n{}\n", spellings[0])).unwrap();
    let beside = dir.0.join("heartwood-devnet-relay.service.d");
    fs::create_dir(&beside).unwrap();
    let reset = "[Service]\nExecStart =\nExecStart = /opt/old/heartwood relay run\n";
    fs::write(beside.join("override.conf"), reset).unwrap();
    let read = unit_exec_start(&file, &[]).unwrap();
    assert_eq!(read, ["/opt/old/heartwood", "relay", "run"]);
    // `ExecStartPre` is another key, spaced or not.
    let pre =
        "[Service]\nExecStartPre = /bin/true\nExecStart=\nExecStart=/srv/bin/heartwood relay run\n";
    fs::write(beside.join("override.conf"), pre).unwrap();
    assert_eq!(
        unit_exec_start(&file, &[]).unwrap()[0],
        "/srv/bin/heartwood"
    );
    // `Wants=` folded over two lines names both units.
    let forger = dir.0.join("heartwood-devnet-forger.service");
    let wants = "[Unit]\nWants = a-devnet-relay.service \\\n  b-devnet-relay.service\n";
    fs::write(&forger, wants).unwrap();
    assert_eq!(
        unit_wants(&forger, &[]),
        ["a-devnet-relay.service", "b-devnet-relay.service"]
    );
}

/// A scratch directory in the target directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-update-plan");
        fs::create_dir_all(&root).unwrap();
        // Concurrent invocations can even share a pid across namespaces. Claim a fresh
        // directory before copying an executable, and only clean up our own files.
        for n in 0..1024 {
            let dir = root.join(format!("{name}-{}-{n}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Scratch(fs::canonicalize(dir).unwrap()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{}: {e}", dir.display()),
            }
        }
        panic!("no free scratch directory for {name}")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn concurrent_invocations_never_replace_another_fixtures_executable() {
    let first = Scratch::new("same-name");
    let file = first.0.join("heartwood");
    fs::write(&file, b"first executable").unwrap();
    let second = Scratch::new("same-name");
    assert_ne!(first.0, second.0);
    assert!(!second.0.join("heartwood").exists());
    drop(second);
    assert_eq!(fs::read(file).unwrap(), b"first executable");
}

/// The parent starts a copy of this test executable under the installed name. Keep its inode
/// in use until the parent reaps the child, even if the host uses a multicall utility suite.
#[test]
fn hold_executable_open() {
    if std::env::var_os("HEARTWOOD_TEST_HOLD_EXE").is_some() {
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// A copy of this test executable, killed and reaped by the caller.
fn sleeper(path: &Path) -> Child {
    // During a concurrent spawn, the child could briefly inherit the other fixture's
    // writable descriptor before exec closes it. Keep copy and spawn together.
    static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LAUNCH.lock().unwrap();
    fs::copy(std::env::current_exe().unwrap(), path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    Command::new(path)
        .args(["--exact", "hold_executable_open"])
        .env("HEARTWOOD_TEST_HOLD_EXE", "1")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn a_process_is_listed_as_a_user_of_the_file_until_the_file_is_replaced() {
    let dir = Scratch::new("runs-file");
    let target = dir.0.join("heartwood");
    let mut child = sleeper(&target);
    let pid = child.id();
    let found = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        users_of(&target) == [pid]
    });
    assert!(found, "{:?}", users_of(&target));
    // The file replaced by a rename, as update replaces it: the process runs the old inode.
    let new = dir.0.join(".heartwood.new");
    fs::copy(&target, &new).unwrap();
    fs::rename(&new, &target).unwrap();
    assert!(users_of(&target).is_empty());
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_process_started_before_the_mark_is_told_by_its_start_time_not_by_its_exe() {
    let dir = Scratch::new("started-after");
    let before = Mark::now();
    let mut child = sleeper(&dir.0.join("heartwood"));
    let pid = child.id();
    // A mark taken before the process started: it started after it.
    assert_eq!(started_after(pid, before), Ok(()));
    std::thread::sleep(Duration::from_millis(300));
    // The mark is now: the process started 300 ms before it.
    let error = started_after(pid, Mark::now()).unwrap_err();
    assert!(
        error.contains("started before the binary was replaced"),
        "{error}"
    );
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(started_after(pid, before).is_err());
}

#[test]
fn a_role_whose_recorded_program_is_another_file_is_refused_before_any_change() {
    let dir = Scratch::new("program");
    let flags = InstanceFlags {
        token: Some("heartwood".into()),
        network: Some("devnet".into()),
    };
    let env = |name: &str| match name {
        "XDG_CONFIG_HOME" => Some(dir.0.join("config").display().to_string()),
        "XDG_DATA_HOME" => Some(dir.0.join("data").display().to_string()),
        _ => None,
    };
    let relay = resolve(Role::Relay, &flags, &env, &dir.0, &dir.0).unwrap();
    // A stopped role with no record: refused as its own restart refuses it.
    let target = dir.0.join("heartwood");
    fs::write(&target, "").unwrap();
    let error = check_program(&relay, &target).unwrap_err().to_string();
    assert!(error.starts_with("heartwood-devnet-relay"), "{error}");
}

#[test]
fn schema_change_never_restarts_the_incompatible_binary() {
    let steps = plan(&relay_and_forger(), &chosen(&relay_and_forger(), &all()));
    for failed_swap in [true, false] {
        let fake = Fake {
            incompatible: true,
            swap_fails: failed_swap,
            start_fails: Some("relay"),
            ..Fake::default()
        };
        let error = run(&steps, &fake).0.unwrap_err();
        assert!(error.contains("left stopped"), "{error}");
        let actions = fake.acts();
        assert!(!actions.contains(&"swap back".to_owned()));
        assert!(!actions.contains(&"start heartwood-devnet-forger".to_owned()));
        assert_eq!(
            actions.iter().filter(|s| s.starts_with("start ")).count(),
            usize::from(!failed_swap)
        );
    }
}

#[test]
fn explicit_restart_starts_both_roles_but_only_restores_those_that_ran() {
    for relay in [true, false] {
        for forger in [true, false] {
            let roles = [
                known("node", Role::Relay, relay),
                known("node", Role::Forger, forger),
            ];
            let steps = plan(&roles, &chosen(&roles, &all()));
            let fine = Fake {
                synced: true,
                ..Fake::default()
            };
            run(&steps, &fine).0.unwrap();
            let acts = fine.acts();
            assert_eq!(acts.contains(&"stop node-devnet-relay".into()), relay);
            assert_eq!(acts.contains(&"stop node-devnet-forger".into()), forger);
            assert!(acts.ends_with(&[
                "start node-devnet-relay".into(),
                "exe? node-devnet-relay".into(),
                "synced? node-devnet-relay".into(),
                "start node-devnet-forger".into(),
                "exe? node-devnet-forger".into(),
            ]));
            for failed in ["relay", "forger", "swap"] {
                let fake = Fake {
                    start_fails: Some(failed),
                    swap_fails: failed == "swap",
                    synced: true,
                    ..Fake::default()
                };
                let why = run(&steps, &fake).0.unwrap_err();
                assert!(!why.contains("left stopped:"), "{why}");
                let acts = fake.acts();
                let pivot = if failed == "swap" {
                    "swap"
                } else {
                    "swap back"
                };
                let at = acts.iter().position(|call| call == pivot).unwrap();
                let restored = &acts[at + 1..];
                assert_eq!(
                    restored.contains(&"start node-devnet-relay".into()),
                    relay,
                    "{acts:?}"
                );
                assert_eq!(
                    restored.contains(&"start node-devnet-forger".into()),
                    forger,
                    "{acts:?}"
                );
                if relay && forger {
                    let expected = ["synced? node-devnet-relay", "start node-devnet-forger"];
                    assert!(restored.windows(2).any(|w| w == expected));
                } else if !relay {
                    assert!(!restored.contains(&"synced? node-devnet-relay".into()));
                }
            }
        }
    }
}

#[test]
fn a_partial_stop_restores_the_forger_only_after_sync() {
    let roles = relay_and_forger();
    let fake = Fake {
        stop_fails: Some("relay"),
        synced: true,
        ..Fake::default()
    };
    let why = run(&plan(&roles, &roles), &fake).0.unwrap_err();
    assert!(!why.contains("left stopped:"), "{why}");
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-forger",
            "stop heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger"
        ]
    );
}

#[test]
fn a_failed_start_in_one_profile_does_not_strand_the_next_on_rollback() {
    let roles = [
        known("one", Role::Relay, true),
        known("two", Role::Relay, true),
        known("two", Role::Forger, true),
    ];
    let fake = Fake {
        start_fails: Some("one-devnet-relay"),
        synced: true,
        ..Fake::default()
    };
    let why = run(&plan(&roles, &roles), &fake).0.unwrap_err();
    assert!(!why.contains("left stopped:"), "{why}");
    assert!(fake.acts().ends_with(&[
        "start one-devnet-relay".into(),
        "exe? one-devnet-relay".into(),
        "start two-devnet-relay".into(),
        "exe? two-devnet-relay".into(),
        "synced? two-devnet-relay".into(),
        "start two-devnet-forger".into(),
        "exe? two-devnet-forger".into()
    ]));
}

#[test]
fn failed_restoration_of_one_relay_does_not_block_another_profiles_forger() {
    let roles = [
        known("one", Role::Relay, true),
        known("one", Role::Forger, true),
        known("two", Role::Relay, true),
        known("two", Role::Forger, true),
    ];
    let fake = Fake {
        start_fails: Some("one-devnet-relay"),
        restore_fails: Some("one-devnet-relay"),
        synced: true,
        ..Fake::default()
    };
    let why = run(&plan(&roles, &roles), &fake).0.unwrap_err();
    assert!(why.contains("one-devnet-forger"), "{why}");
    assert!(why.contains("one-devnet-relay"), "{why}");
    assert!(!why.contains("two-devnet"), "{why}");
    let acts = fake.acts();
    assert!(!acts.contains(&"start one-devnet-forger".into()));
    assert!(acts.contains(&"start two-devnet-forger".into()));
}

/// A relay that fails on the new binary and again after the rollback, while its supervisor still
/// starts it again and again, is not stopped: it is named as still being started by its
/// supervisor, with the command that ends it, and only its forger is left stopped.
#[test]
fn a_relay_its_supervisor_still_starts_after_the_rollback_is_not_named_as_left_stopped() {
    let roles = relay_and_forger();
    let fake = Fake {
        start_fails: Some("relay"),
        restore_fails: Some("relay"),
        still_starting: Some("relay"),
        synced: true,
        ..Fake::default()
    };
    let why = run(&plan(&roles, &roles), &fake).0.unwrap_err();
    assert!(
        why.contains(
            "\nstill being started by its supervisor: heartwood-devnet-relay (`heartwood relay stop --token heartwood --network devnet` ends it)"
        ),
        "{why}"
    );
    assert!(
        why.contains("\nleft stopped: heartwood-devnet-forger\n"),
        "{why}"
    );
    assert!(
        why.contains("heartwood forger start --token heartwood"),
        "{why}"
    );
}

/// The same relay under its unit, which the manager still starts again and again: it is named as
/// still being started by systemd, not by its supervisor, and only its forger is left stopped.
#[test]
fn a_relay_its_unit_still_starts_after_the_rollback_is_named_as_started_by_systemd() {
    let roles = relay_and_forger();
    let fake = Fake {
        start_fails: Some("relay"),
        restore_fails: Some("relay"),
        still_starting: Some("relay"),
        synced: true,
        unit_scope: Some(Scope::User),
        ..Fake::default()
    };
    let why = run(&plan(&roles, &roles), &fake).0.unwrap_err();
    assert!(
        why.contains(
            "\nstill being started by systemd: heartwood-devnet-relay (`heartwood relay stop --token heartwood --network devnet` ends it)"
        ),
        "{why}"
    );
    assert!(!why.contains("by its supervisor"), "{why}");
    assert!(
        why.contains("\nleft stopped: heartwood-devnet-forger\n"),
        "{why}"
    );
}

#[test]
fn a_timeout_names_the_requested_forger_even_when_it_was_down_before_the_update() {
    let roles = [
        known("node", Role::Relay, false),
        known("node", Role::Forger, false),
    ];
    let why = run(&plan(&roles, &chosen(&roles, &all())), &Fake::default())
        .0
        .unwrap_err();
    assert!(why.contains("left stopped: node-devnet-forger"), "{why}");
    assert!(why.contains("heartwood forger start --token node"), "{why}");
}

#[test]
fn a_stopped_role_started_elsewhere_during_the_update_is_never_stopped_by_rollback() {
    let roles = [known("node", Role::Relay, false)];
    let fake = Fake {
        raced: Some("relay"),
        ..Fake::default()
    };
    let why = run(&plan(&roles, &chosen(&roles, &all())), &fake)
        .0
        .unwrap_err();
    assert!(why.contains("already running"), "{why}");
    assert_eq!(
        fake.acts(),
        ["swap", "start node-devnet-relay", "swap back"]
    );
}

/// Every order of `n` start times.
fn orders(n: usize) -> Vec<Vec<i64>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut all = vec![];
    for rest in orders(n - 1) {
        for at in 0..n {
            let mut order: Vec<i64> = rest
                .iter()
                .map(|&t| if t > at as i64 { t + 1 } else { t })
                .collect();
            order.push(at as i64 + 1);
            all.push(order);
        }
    }
    all
}

/// One role of a token in [`every_token`]: whether it runs, when it started, and whether it
/// stands (its last run did not end `errored`).
type Spec = (Role, bool, i64, bool);

/// Every combination of one token's relay, core, indexer and forger: each absent, stopped or
/// running (at most one of the relay, core and indexer runs, as they share a lock), started in
/// every order, each standing or not (its last run errored).
fn every_token() -> Vec<Vec<Spec>> {
    let roles = [Role::Relay, Role::Core, Role::Indexer, Role::Forger];
    let mut all = vec![];
    for states in 0..81u32 {
        let state = |i: usize| states / 3u32.pow(i as u32) % 3;
        let present: Vec<(Role, bool)> = (0..4)
            .filter(|&i| state(i) != 0)
            .map(|i| (roles[i], state(i) == 2))
            .collect();
        let chains = present.iter().filter(|(r, on)| *on && *r != Role::Forger);
        if chains.count() > 1 {
            continue;
        }
        for (order, standing) in orders(present.len())
            .iter()
            .flat_map(|order| (0..1u32 << present.len()).map(move |standing| (order, standing)))
        {
            let roles = present.iter().zip(order).enumerate();
            let roles = roles
                .map(|(i, (&(role, running), &at))| (role, running, at, standing >> i & 1 == 1));
            all.push(roles.collect());
        }
    }
    all
}

/// The rules over one plan of `roles` (as a command reads them) of a token that has a relay of its
/// own when `relay` is given: no wait for an indexer's sync; a forger that did not run starts only
/// after its token's relay is synced, unless the token has no relay (it then drives a relay
/// elsewhere), and never beside a core; a stopped forger not started is named in `notes`.
fn check_rules(
    roles: &[Known],
    relay: Option<&Instance>,
    steps: &[Step],
    notes: &[String],
    what: &str,
) {
    let of = |role| roles.iter().find(|k| k.instance.role == role);
    let at = |step: &Step| steps.iter().position(|s| s == step);
    for step in steps {
        if let Step::WaitSynced(i) = step {
            assert_ne!(i.role, Role::Indexer, "{what}: {roles:?} {steps:?}");
        }
    }
    let Some(forger) = of(Role::Forger).filter(|f| !f.running) else {
        return;
    };
    let start = at(&Step::Start(forger.instance.clone()));
    let Some(start) = start else {
        let name = forger.instance.name();
        let named = notes.iter().any(|n| n.contains(&name));
        assert!(
            named,
            "{what}: {name} left unsaid: {roles:?} {steps:?} {notes:?}"
        );
        return;
    };
    if let Some(relay) = relay {
        let wait = at(&Step::WaitSynced(relay.clone()));
        let waited = wait.is_some_and(|w| w < start);
        assert!(
            waited,
            "{what}: forger with its relay stopped: {roles:?} {steps:?}"
        );
    }
    if let Some(core) = of(Role::Core) {
        let core_runs = core.running || at(&Step::Start(core.instance.clone())).is_some();
        assert!(
            !core_runs,
            "{what}: forger beside a core: {roles:?} {steps:?}"
        );
    }
}

#[test]
fn over_every_combination_of_a_tokens_roles_a_forger_waits_for_its_relay_and_no_plan_for_an_indexer()
 {
    let tokens = every_token();
    assert_eq!(tokens.len(), 4313);
    let mut token = Token::new("every-combination", "every");
    for specs in &tokens {
        // The token on disk, read as `start all` and `update` read it: a running indexer or core
        // holds its relay's lock, so that relay reads as running and is no role of its own.
        token.stop_all();
        token.clear();
        for &(role, _, at, standing) in specs {
            token.ran(role, at, standing);
        }
        for &(role, running, ..) in specs {
            if running {
                token.runs(role);
            }
        }
        let roles = &token.known();
        let has_relay = specs.iter().any(|s| s.0 == Role::Relay);
        let relay = has_relay.then(|| token.of(Role::Relay));
        for (forger, wait) in [(false, false), (false, true), (true, true)] {
            let steps = plan_start(roles, forger, wait).unwrap();
            let notes = steps.iter().filter_map(|s| match s {
                Step::Note(n) => Some(n.clone()),
                _ => None,
            });
            let notes: Vec<String> = notes.collect();
            let what = format!("start all (forger {forger}, wait {wait}) {specs:?}");
            check_rules(roles, relay, &steps, &notes, &what);
        }
        // `update --restart`: the plan, and the notes it prints.
        let (chosen, notes) = chosen_noted(roles, &all()).unwrap();
        let steps = plan(roles, &chosen);
        let what = format!("update --restart {specs:?}");
        check_rules(roles, relay, &steps, &notes, &what);
    }
}

#[test]
fn a_role_flag_on_the_current_release_takes_only_a_role_on_an_earlier_build_and_says_so() {
    let roles = [
        known("node", Role::Relay, true),
        known("node", Role::Forger, true),
        known("other", Role::Relay, true),
    ];
    let names = |chosen: &[Known]| chosen.iter().map(|k| k.instance.name()).collect::<Vec<_>>();
    // Up to date: nothing is stopped, and each named role is said.
    let (chosen, notes) = chosen_older(&roles, &[Role::Relay, Role::Forger], |_| Some(false));
    assert!(chosen.is_empty(), "{chosen:?}");
    assert_eq!(
        notes,
        [
            "not restarted: node-devnet-relay: it already runs the installed release",
            "not restarted: node-devnet-forger: it already runs the installed release",
            "not restarted: other-devnet-relay: it already runs the installed release",
        ]
    );
    // Only node's relay runs an earlier build: it is taken, with its running forger.
    let older = |i: &Instance| Some(i.token == "node" && i.role == Role::Relay);
    let (chosen, notes) = chosen_older(&roles, &[Role::Relay], older);
    assert_eq!(names(&chosen), ["node-devnet-relay", "node-devnet-forger"]);
    assert_eq!(
        notes,
        ["not restarted: other-devnet-relay: it already runs the installed release"]
    );
    // A row with no version is left, and said so; a role not named says nothing.
    let (chosen, notes) = chosen_older(&roles, &[Role::Forger], |_| None);
    assert!(chosen.is_empty(), "{chosen:?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0]
            .starts_with("not restarted: node-devnet-forger: which release it runs cannot be read")
    );
}

#[test]
fn a_relay_or_core_flag_on_the_current_release_covers_its_forger_and_names_each_stopped_role() {
    let names = |chosen: &[Known]| chosen.iter().map(|k| k.instance.name()).collect::<Vec<_>>();
    let up_to_date = "not restarted: node-devnet-relay: it already runs the installed release";
    // The relay runs the installed release and its forger an earlier build: the forger is taken.
    // Another token's forger is not covered.
    let roles = [
        known("node", Role::Relay, true),
        known("node", Role::Forger, true),
        known("other", Role::Forger, true),
    ];
    let older = |i: &Instance| Some(i.role == Role::Forger);
    let (chosen, notes) = chosen_older(&roles, &[Role::Relay], older);
    assert_eq!(names(&chosen), ["node-devnet-forger"]);
    assert_eq!(notes, [up_to_date]);
    // The forger runs the installed release too: it is said, as the relay is.
    let (chosen, notes) = chosen_older(&roles, &[Role::Relay], |_| Some(false));
    assert!(chosen.is_empty(), "{chosen:?}");
    let forger = "not restarted: node-devnet-forger: it already runs the installed release";
    assert_eq!(notes, [up_to_date, forger]);
    // A forger an earlier run left stopped is named.
    let roles = [
        known("node", Role::Relay, true),
        known("node", Role::Forger, false),
    ];
    let (chosen, notes) = chosen_older(&roles, &[Role::Relay], |_| Some(false));
    assert!(chosen.is_empty(), "{chosen:?}");
    let stopped = "node-devnet-forger is not running: update leaves it stopped";
    assert_eq!(notes, [up_to_date, stopped]);
    // A named core covers its forger the same way, and a named role that is stopped is named.
    let roles = [
        known("node", Role::Core, false),
        known("node", Role::Forger, true),
    ];
    let (chosen, notes) = chosen_older(&roles, &[Role::Core], |_| Some(true));
    assert_eq!(names(&chosen), ["node-devnet-forger"]);
    assert_eq!(
        notes,
        ["node-devnet-core is not running: update leaves it stopped"]
    );
}
