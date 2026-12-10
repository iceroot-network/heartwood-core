//! The plan and the order of several roles at once ([`heartwood_cli::lifecycle`]) over a recording
//! fake of the process operations: the forger rule, the relay or core tie-break, the order of
//! several tokens, the sync wait, and a failed step that ends the run.

use std::cell::RefCell;
use std::path::Path;
use std::time::Duration;

use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_cli::lifecycle::{
    Known, Lifecycle, PlanError, Step, execute, parse_duration, plan_restart, plan_start,
    plan_stop, pretty_duration,
};
use heartwood_cli::process::Stopped;
use heartwood_cli::seams::{Instance, Role, StatusRow, SupervisedStatus};

fn instance(token: &str, role: Role) -> Instance {
    let flags = InstanceFlags {
        token: Some(token.into()),
        network: Some("devnet".into()),
    };
    let home = Path::new("/srv/test-home");
    resolve(role, &flags, &|_| None, home, home).unwrap()
}

fn known(token: &str, role: Role, running: bool, started: Option<i64>) -> Known {
    Known {
        instance: instance(token, role),
        running,
        started_at_ms: started,
    }
}

fn name(token: &str, role: Role) -> String {
    format!("{token}-devnet-{role}")
}

/// The calls the fake was asked for, in order, and what it answers.
#[derive(Default)]
struct Fake {
    calls: RefCell<Vec<String>>,
    /// Whether a relay reads as synced.
    synced: bool,
    /// The role whose stop fails.
    stop_fails: Option<String>,
    /// The role whose start check fails.
    check_fails: Option<String>,
    /// Whether every role reads as stopped already.
    already: bool,
}

impl Lifecycle for Fake {
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError> {
        self.calls
            .borrow_mut()
            .push(format!("check {}", instance.name()));
        match self.check_fails.as_deref() == Some(&instance.name()) {
            true => Err(ProcessError::Refused {
                name: instance.name(),
                reason: "sealed keys and no passphrase file".into(),
            }),
            false => Ok(()),
        }
    }

    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError> {
        self.calls
            .borrow_mut()
            .push(format!("stop {}", instance.name()));
        if self.stop_fails.as_deref() == Some(&instance.name()) {
            let (name, seconds) = (instance.name(), 35);
            return Err(ProcessError::Timeout { name, seconds });
        }
        Ok(if self.already {
            Stopped::Already
        } else {
            Stopped::Now
        })
    }

    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        self.calls
            .borrow_mut()
            .push(format!("start {}", instance.name()));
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
        self.calls
            .borrow_mut()
            .push(format!("synced? {}", instance.name()));
        match self.synced {
            true => Ok(true),
            false => Err("no API answer".into()),
        }
    }

    fn pause(&self, _: Duration) {}
}

/// The calls of the fake, without the checks.
fn acts(fake: &Fake) -> Vec<String> {
    let calls = fake.calls.borrow();
    calls
        .iter()
        .filter(|c| !c.starts_with("check "))
        .cloned()
        .collect()
}

fn run(steps: &[Step], fake: &Fake) -> (Result<(), String>, Vec<String>) {
    let mut lines = Vec::new();
    let done = execute(steps, fake, Duration::from_secs(3), &mut |l| lines.push(l));
    (done.map_err(|e| e.to_string()), lines)
}

#[test]
fn start_all_never_starts_a_leftover_forger_or_a_core_without_the_forger_flag() {
    let roles = [
        known("heartwood", Role::Relay, false, Some(10)),
        known("heartwood", Role::Forger, false, Some(11)),
    ];
    let steps = plan_start(&roles, false, true).unwrap();
    let starts: Vec<&Step> = steps
        .iter()
        .filter(|s| matches!(s, Step::Start(_)))
        .collect();
    assert_eq!(starts, [&Step::Start(instance("heartwood", Role::Relay))]);
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    assert_eq!(done, Ok(()));
    assert!(lines.contains(&format!(
        "forger not started: {}: pass --forger to start it",
        name("heartwood", Role::Forger)
    )));
    assert!(
        !acts(&fake)
            .iter()
            .any(|c| c.contains("forger") && c.starts_with("start"))
    );

    // A core forges: it too waits for the word.
    let core = [known("heartwood", Role::Core, false, Some(10))];
    let steps = plan_start(&core, false, true).unwrap();
    assert!(
        !steps
            .iter()
            .any(|s| matches!(s, Step::Start(_) | Step::WaitSynced(_)))
    );
    let with = plan_start(&core, true, true).unwrap();
    assert_eq!(
        with,
        [
            Step::Start(instance("heartwood", Role::Core)),
            Step::WaitSynced(instance("heartwood", Role::Core)),
        ]
    );
}

#[test]
fn start_all_with_the_forger_flag_starts_it_only_after_its_relay_is_synced() {
    let roles = [
        known("heartwood", Role::Forger, false, Some(11)),
        known("heartwood", Role::Relay, false, Some(10)),
    ];
    assert_eq!(
        plan_start(&roles, true, false),
        Err(PlanError::ForgerWithoutWait)
    );
    let steps = plan_start(&roles, true, true).unwrap();
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    assert_eq!(done, Ok(()));
    assert_eq!(
        acts(&fake),
        [
            format!("start {}", name("heartwood", Role::Relay)),
            format!("synced? {}", name("heartwood", Role::Relay)),
            format!("start {}", name("heartwood", Role::Forger)),
        ]
    );
    assert!(lines.contains(&format!(
        "started {} (pid 42, supervisor)",
        name("heartwood", Role::Forger)
    )));

    // A relay that never syncs: no forger, exit 1, and the forger named as left stopped.
    let fake = Fake::default();
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("not synced after 3s"), "{error}");
    assert!(error.contains(&format!(
        "left stopped: {}",
        name("heartwood", Role::Forger)
    )));
    assert!(
        !acts(&fake)
            .iter()
            .any(|c| *c == format!("start {}", name("heartwood", Role::Forger)))
    );
}

#[test]
fn the_relay_or_core_started_last_wins_and_neither_with_a_time_is_refused() {
    let both = |relay, core| {
        [
            known("heartwood", Role::Relay, false, relay),
            known("heartwood", Role::Core, false, core),
        ]
    };
    let started = |steps: Vec<Step>| -> Vec<Step> {
        steps
            .into_iter()
            .filter(|s| matches!(s, Step::Start(_)))
            .collect()
    };
    let relay = Step::Start(instance("heartwood", Role::Relay));
    let core = Step::Start(instance("heartwood", Role::Core));
    assert_eq!(
        started(plan_start(&both(Some(20), Some(10)), true, true).unwrap()),
        std::slice::from_ref(&relay)
    );
    assert_eq!(
        started(plan_start(&both(Some(10), Some(20)), true, true).unwrap()),
        [core]
    );
    assert_eq!(
        started(plan_start(&both(Some(10), None), true, true).unwrap()),
        [relay]
    );
    assert_eq!(
        plan_start(&both(None, None), true, true),
        Err(PlanError::RelayAndCore {
            relay: name("heartwood", Role::Relay),
            core: name("heartwood", Role::Core),
        })
    );
}

#[test]
fn several_tokens_stop_forgers_then_indexers_then_relays_and_start_the_other_way() {
    let roles = [
        known("heartwood", Role::Relay, true, Some(1)),
        known("indexer", Role::Indexer, true, Some(2)),
        known("indexer", Role::Relay, true, Some(3)),
        known("heartwood", Role::Forger, true, Some(4)),
    ];
    let stops: Vec<Step> = plan_stop(&roles);
    assert_eq!(
        stops,
        [
            Step::Stop(instance("heartwood", Role::Forger)),
            Step::Stop(instance("indexer", Role::Indexer)),
            Step::Stop(instance("heartwood", Role::Relay)),
            Step::Stop(instance("indexer", Role::Relay)),
        ]
    );
    let restart = plan_restart(&roles);
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let (done, _) = run(&restart, &fake);
    assert_eq!(done, Ok(()));
    let order = [
        "stop heartwood-devnet-forger",
        "stop indexer-devnet-indexer",
        "stop heartwood-devnet-relay",
        "stop indexer-devnet-relay",
        "start heartwood-devnet-relay",
        "start indexer-devnet-relay",
        "synced? heartwood-devnet-relay",
        "synced? indexer-devnet-relay",
        "start indexer-devnet-indexer",
        "start heartwood-devnet-forger",
    ];
    assert_eq!(acts(&fake), order);
}

#[test]
fn restart_all_starts_again_only_what_ran_and_a_forger_only_after_the_sync() {
    let roles = [
        known("heartwood", Role::Relay, true, Some(1)),
        known("heartwood", Role::Forger, false, Some(2)),
    ];
    let steps = plan_restart(&roles);
    assert_eq!(
        steps,
        [
            Step::Note(format!(
                "not running, left stopped: {}",
                name("heartwood", Role::Forger)
            )),
            Step::Stop(instance("heartwood", Role::Relay)),
            Step::Start(instance("heartwood", Role::Relay)),
        ]
    );
    // A running forger whose relay does not sync is left stopped, and the run fails.
    let roles = [
        known("heartwood", Role::Relay, true, Some(1)),
        known("heartwood", Role::Forger, true, Some(2)),
    ];
    let fake = Fake::default();
    let (done, _) = run(&plan_restart(&roles), &fake);
    let error = done.unwrap_err();
    assert!(
        error.contains(&format!(
            "left stopped: {}",
            name("heartwood", Role::Forger)
        )),
        "{error}"
    );
    assert_eq!(
        acts(&fake).last().unwrap(),
        &format!("synced? {}", name("heartwood", Role::Relay))
    );
}

#[test]
fn a_failed_check_changes_nothing_and_a_failed_stop_ends_the_run_before_any_start() {
    let roles = [
        known("heartwood", Role::Relay, true, Some(1)),
        known("heartwood", Role::Forger, true, Some(2)),
    ];
    let steps = plan_restart(&roles);
    let fake = Fake {
        check_fails: Some(name("heartwood", Role::Forger)),
        synced: true,
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    assert!(done.unwrap_err().contains("nothing was stopped or started"));
    assert!(acts(&fake).is_empty());

    let fake = Fake {
        stop_fails: Some(name("heartwood", Role::Relay)),
        synced: true,
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("did not stop"), "{error}");
    assert!(error.contains(&format!(
        "left stopped: {}",
        name("heartwood", Role::Forger)
    )));
    assert!(!acts(&fake).iter().any(|c| c.starts_with("start")));
}

#[test]
fn stop_all_says_which_roles_were_stopped_already() {
    let roles = [known("heartwood", Role::Relay, false, Some(1))];
    let fake = Fake {
        already: true,
        ..Fake::default()
    };
    let (done, lines) = run(&plan_stop(&roles), &fake);
    assert_eq!(done, Ok(()));
    assert_eq!(
        lines,
        [format!(
            "already stopped: {}",
            name("heartwood", Role::Relay)
        )]
    );
}

#[test]
fn durations_read_and_print_in_seconds_minutes_and_hours() {
    for (text, seconds) in [("90", 90), ("90s", 90), ("10m", 600), ("2h", 7200)] {
        assert_eq!(
            parse_duration(text),
            Ok(Duration::from_secs(seconds)),
            "{text}"
        );
    }
    for text in ["", "0", "0m", "m", "10d", "-1s", "1.5m"] {
        assert!(parse_duration(text).is_err(), "{text}");
    }
    for (seconds, text) in [(90, "90s"), (600, "10m"), (7200, "2h"), (3660, "61m")] {
        assert_eq!(pretty_duration(Duration::from_secs(seconds)), text);
    }
}
