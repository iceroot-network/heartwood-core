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
use heartwood_cli::lifecycle::{Known, Lifecycle, Step};
use heartwood_cli::process::Stopped;
use heartwood_cli::seams::{Instance, Role, StatusRow, SupervisedStatus};
use heartwood_cli::update_run::{
    Mark, Restart, UpdateOps, check_program, chosen, exec_start, execute, plan, plan_reviving,
    record, recorded, revive, started_after, users_of,
};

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
    }
}

/// The calls the fake was asked for, in order, and what it answers.
#[derive(Default)]
struct Fake {
    calls: RefCell<Vec<String>>,
    /// Whether a relay reads as synced.
    synced: bool,
    /// The role whose stop fails.
    stop_fails: Option<&'static str>,
    /// The role whose start check fails.
    check_fails: Option<&'static str>,
    /// The role whose start fails.
    start_fails: Option<&'static str>,
    /// The role that does not run the new file (until the old one is back).
    wrong_file: Option<&'static str>,
    /// The roles found stopped already at their stop (stopped by another hand since the plan).
    already: &'static [&'static str],
    /// Whether the replacement fails.
    swap_fails: bool,
    /// Whether the previous binary is in place again.
    swapped_back: Cell<bool>,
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
        if self.is(self.start_fails, instance) && !self.swapped_back.get() {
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
        match self.synced {
            true => Ok(true),
            false => Err("no API answer".into()),
        }
    }

    fn pause(&self, _: Duration) {}
}

impl UpdateOps for Fake {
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
fn a_recorded_forger_the_failed_update_left_stopped_starts_again_after_the_relays_sync_without_a_stop()
 {
    // The relay runs on the previous binary again; the forger the update stopped does not run.
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, false),
    ];
    let recorded = vec!["heartwood-devnet-forger".to_owned()];
    let (planned, revived) = revive(&roles, &recorded);
    assert_eq!(revived, recorded);
    let steps = plan_reviving(&planned, &chosen(&planned, &all()), &revived);
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    assert_eq!(done, Ok(()));
    // The forger is never stopped (a stop would find it stopped and leave it so), and starts last.
    assert_eq!(
        fake.acts(),
        [
            "stop heartwood-devnet-relay",
            "swap",
            "start heartwood-devnet-relay",
            "exe? heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger",
            "exe? heartwood-devnet-forger",
        ]
    );
    assert!(lines.contains(&"started heartwood-devnet-forger (pid 42, supervisor)".to_owned()));
    // Without the record the forger is not among the roles, as before.
    let (planned, revived) = revive(&roles, &[]);
    assert!(revived.is_empty());
    let chosen = chosen(&planned, &all());
    assert_eq!(chosen.len(), 1, "only the running relay");
    // A forger not recorded, or recorded and running, is not revived.
    let both = vec![known("heartwood", Role::Forger, true), roles[1].clone()];
    let named = vec![
        "heartwood-devnet-forger".to_owned(),
        "other-devnet-forger".to_owned(),
    ];
    assert_eq!(revive(&both, &named).1, ["heartwood-devnet-forger"]);
    assert_eq!(revive(&both[..1], &named).1, Vec::<String>::new());
}

#[test]
fn a_revived_forger_whose_relay_does_not_sync_stays_stopped_and_is_named() {
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, false),
    ];
    let (planned, revived) = revive(&roles, &["heartwood-devnet-forger".to_owned()]);
    let steps = plan_reviving(&planned, &chosen(&planned, &all()), &revived);
    let fake = Fake::default();
    let (done, _) = run(&steps, &fake);
    let reason = done.unwrap_err();
    assert!(reason.contains("no API answer"), "{reason}");
    assert!(
        !fake
            .acts()
            .contains(&"start heartwood-devnet-forger".to_owned()),
        "{:?}",
        fake.acts()
    );
}

#[test]
fn the_roles_an_update_meant_to_run_are_kept_in_one_file_and_forgotten_when_none_is_left() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("update-running-before");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert!(recorded(&dir).is_empty());
    let names = ["a-devnet-forger".to_owned(), "a-devnet-relay".to_owned()];
    record(&dir, &names).unwrap();
    assert_eq!(recorded(&dir), names);
    record(&dir, &names[..1]).unwrap();
    assert_eq!(recorded(&dir), names[..1]);
    record(&dir, &[]).unwrap();
    assert!(recorded(&dir).is_empty());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "no file is left");
    record(&dir, &[]).unwrap();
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
fn a_forger_that_does_not_run_is_never_started_and_unchosen_roles_are_left_alone() {
    let roles = vec![
        known("heartwood", Role::Relay, true),
        known("heartwood", Role::Forger, false),
    ];
    let steps = plan(&roles, &chosen(&roles, &all()));
    let fake = Fake::default();
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert!(!fake.acts().iter().any(|c| c.contains("forger")));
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

/// A scratch directory in the target directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("cli-update-plan")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(fs::canonicalize(dir).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A copy of `sleep` at `path`, run; killed and reaped by the caller.
fn sleeper(path: &Path) -> Child {
    let sleep = ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap();
    fs::copy(sleep, path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    Command::new(path).arg("30").spawn().unwrap()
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
