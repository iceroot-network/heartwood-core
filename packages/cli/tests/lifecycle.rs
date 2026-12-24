//! The plan and the order of several roles at once ([`heartwood_cli::lifecycle`]) over a recording
//! fake of the process operations: the forger rule, the relay or core tie-break, the order of
//! several tokens, the sync wait, and a failed step that ends the run.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::time::Duration;

use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_cli::lifecycle::{
    HALT_POLLS, Known, Lifecycle, PlanError, Step, execute, parse_duration, plan_restart,
    plan_start, plan_stop, pretty_duration, without_held,
};
use heartwood_cli::process::Stopped;
use heartwood_cli::seams::{Instance, Role, StatusRow, SupervisedStatus};
use heartwood_cli::update_run::{Restart, chosen_noted, plan};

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

fn known(token: &str, role: Role, running: bool, started: Option<i64>) -> Known {
    Known {
        instance: instance(token, role),
        running,
        started_at_ms: started,
        standing: true,
        holds: Vec::new(),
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
    /// The role that reads as stopped already (stopped by another hand since the plan).
    already_one: Option<String>,
    /// Whether the relay serves no API, so that its sync can never be read.
    no_api: bool,
    /// Whether the forger's unit wants a relay that does not run.
    wants_relay: bool,
    /// The height an unsynced relay stands level with its peers at on an old tip.
    level: Option<u32>,
    /// Whether that height climbs by one on each read (a relay that still downloads).
    climbing: bool,
    /// The reads of the level so far.
    level_reads: Cell<u32>,
    /// Whether the relay's supervisor has given up on it (the role is `errored`).
    given_up: bool,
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
        Ok(
            if self.already || self.already_one.as_deref() == Some(&instance.name()) {
                Stopped::Already
            } else {
                Stopped::Now
            },
        )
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

    fn level_on_old_tip(&self, _: &Instance) -> Option<u32> {
        let reads = self.level_reads.get();
        self.level_reads.set(reads + 1);
        let climbed = if self.climbing { reads } else { 0 };
        self.level.map(|height| height + climbed)
    }

    fn sync_unreadable(&self, _: &Instance) -> Option<String> {
        self.no_api
            .then(|| "it serves no API to read its sync from".to_owned())
    }

    fn given_up(&self, instance: &Instance) -> Option<String> {
        let why = "it exited at its start (exit status: 1): the P2P server cannot listen";
        self.given_up.then(|| format!("{}: {why}", instance.name()))
    }

    fn wants_stopped(&self, instance: &Instance) -> Option<Instance> {
        let forger = instance.role == Role::Forger;
        (self.wants_relay && forger).then(|| Instance {
            role: Role::Relay,
            ..instance.clone()
        })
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

/// The steps of `steps` that start or wait.
fn acts_of(steps: &[Step]) -> Vec<Step> {
    let acts = steps.iter().filter(|s| !matches!(s, Step::Note(_)));
    acts.cloned().collect()
}

/// The notes of `steps`.
fn notes_of(steps: &[Step]) -> Vec<String> {
    let notes = steps.iter().filter_map(|s| match s {
        Step::Note(line) => Some(line.clone()),
        _ => None,
    });
    notes.collect()
}

#[test]
fn a_running_core_or_indexer_answers_for_the_roles_whose_locks_it_holds() {
    let t = "heartwood";
    // A running core holds its relay's and its forger's locks: they read as running, with the
    // pids of an earlier run in their state files, and are no roles of their own.
    let roles = [
        known(t, Role::Relay, true, Some(1)),
        known(t, Role::Forger, true, Some(2)),
        known(t, Role::Core, true, Some(3)),
        known("other", Role::Relay, true, Some(4)),
    ];
    let kept = without_held(&roles);
    assert_eq!(kept, [roles[2].clone(), roles[3].clone()]);
    assert_eq!(
        plan_stop(&kept),
        [
            Step::Stop(instance(t, Role::Core)),
            Step::Stop(instance("other", Role::Relay)),
        ]
    );
    let restart = plan_restart(&kept);
    assert!(
        !restart
            .iter()
            .any(|s| *s == Step::Stop(instance(t, Role::Forger)))
    );
    // An indexer holds its relay's.
    let roles = [
        known(t, Role::Relay, true, Some(1)),
        known(t, Role::Indexer, true, Some(2)),
    ];
    assert_eq!(without_held(&roles), [roles[1].clone()]);
    // A stopped core or indexer holds nothing.
    let roles = [
        known(t, Role::Relay, false, Some(1)),
        known(t, Role::Forger, false, Some(2)),
        known(t, Role::Core, false, Some(3)),
        known(t, Role::Indexer, false, Some(4)),
    ];
    assert_eq!(without_held(&roles), roles);
}

#[test]
fn start_all_with_nothing_to_start_waits_for_no_sync() {
    let t = "heartwood";
    let roles = [
        known(t, Role::Relay, true, Some(1)),
        known(t, Role::Forger, true, Some(2)),
    ];
    let steps = plan_start(&roles, true, true).unwrap();
    assert_eq!(
        notes_of(&steps),
        [
            format!("already running: {}", name(t, Role::Relay)),
            format!("already running: {}", name(t, Role::Forger)),
        ]
    );
    assert_eq!(acts_of(&steps), []);
    let fake = Fake::default();
    assert_eq!(run(&steps, &fake).0, Ok(()));
    assert!(acts(&fake).is_empty());
    // A stopped forger beside a running relay: the relay's sync, then the forger.
    let roles = [
        known(t, Role::Relay, true, Some(1)),
        known(t, Role::Forger, false, Some(2)),
    ];
    assert_eq!(
        acts_of(&plan_start(&roles, true, true).unwrap()),
        [
            Step::WaitSynced(instance(t, Role::Relay)),
            Step::Start(instance(t, Role::Forger)),
        ]
    );
    // Without --forger a running relay is not waited for.
    assert_eq!(acts_of(&plan_start(&roles, false, true).unwrap()), []);
}

#[test]
fn a_core_taken_by_start_all_leaves_the_split_forger_and_says_why_the_relay_is_not_started() {
    let t = "heartwood";
    let roles = [
        known(t, Role::Relay, false, Some(1)),
        known(t, Role::Forger, false, Some(2)),
        known(t, Role::Core, false, Some(3)),
    ];
    // Without --forger: nothing starts, and the notes say why and how to start the relay.
    let steps = plan_start(&roles, false, false).unwrap();
    assert_eq!(acts_of(&steps), []);
    let (core, forger) = (name(t, Role::Core), name(t, Role::Forger));
    let notes = notes_of(&steps);
    assert!(
        notes.iter().any(
            |n| n.starts_with(&format!("not started: {core}: a core forges"))
                && n.contains("`heartwood start relay`")
        ),
        "{notes:?}"
    );
    assert!(notes.contains(&format!(
        "not started: {forger}: it cannot run beside {core}"
    )));
    // With --forger: the core, its sync, and never the split forger, which its lock refuses.
    let steps = plan_start(&roles, true, true).unwrap();
    assert_eq!(
        acts_of(&steps),
        [
            Step::Start(instance(t, Role::Core)),
            Step::WaitSynced(instance(t, Role::Core)),
        ]
    );
    assert!(notes_of(&steps).contains(&format!(
        "not started: {forger}: it cannot run beside {core}"
    )));
    // An indexer never starts beside its token's relay, here the one started last.
    let roles = [
        known(t, Role::Relay, false, Some(2)),
        known(t, Role::Indexer, false, Some(1)),
    ];
    let steps = plan_start(&roles, false, false).unwrap();
    assert_eq!(acts_of(&steps), [Step::Start(instance(t, Role::Relay))]);
    let indexer = name(t, Role::Indexer);
    let relay = name(t, Role::Relay);
    assert_eq!(
        notes_of(&steps),
        [format!(
            "not started: {indexer}: it cannot run beside {relay}"
        )]
    );
}

#[test]
fn start_all_takes_the_indexer_that_ran_after_its_tokens_relay_or_core() {
    let t = "heartwood";
    let (relay, core, indexer) = (
        name(t, Role::Relay),
        name(t, Role::Core),
        name(t, Role::Indexer),
    );
    let roles = [
        known(t, Role::Relay, false, Some(1)),
        known(t, Role::Indexer, false, Some(2)),
    ];
    let steps = plan_start(&roles, false, true).unwrap();
    assert_eq!(acts_of(&steps), [Step::Start(instance(t, Role::Indexer))]);
    let note =
        format!("not started: {relay}: it cannot run beside {indexer}, started in its place");
    assert_eq!(notes_of(&steps), [note]);
    // The relay and the core both left for the indexer started last, with --forger too.
    let roles = [
        known(t, Role::Relay, false, Some(1)),
        known(t, Role::Core, false, Some(2)),
        known(t, Role::Indexer, false, Some(3)),
    ];
    let steps = plan_start(&roles, true, true).unwrap();
    assert_eq!(acts_of(&steps), [Step::Start(instance(t, Role::Indexer))]);
    assert_eq!(notes_of(&steps).len(), 2, "{:?}", notes_of(&steps));
    assert!(
        notes_of(&steps)
            .iter()
            .any(|n| n.starts_with(&format!("not started: {core}: ")))
    );
    // The one that stands wins over a later one whose last run errored.
    let mut errored = known(t, Role::Indexer, false, Some(2));
    errored.standing = false;
    let roles = [known(t, Role::Relay, false, Some(1)), errored];
    let steps = plan_start(&roles, false, true).unwrap();
    assert_eq!(
        acts_of(&steps),
        [
            Step::Start(instance(t, Role::Relay)),
            Step::WaitSynced(instance(t, Role::Relay)),
        ]
    );
}

/// `start all --forger` and `update --restart` over the roles of `token` as a command reads them
/// ([`roles_on_disk::Token::known`]): the acts of the start plan with its notes, and the roles the
/// restart starts with its notes.
fn start_and_restart(token: &Token) -> (Vec<Step>, Vec<String>, Vec<Step>, Vec<String>) {
    let known = token.known();
    let steps = plan_start(&known, true, true).unwrap();
    let all = Restart {
        all: true,
        roles: vec![],
    };
    let (chosen, notes) = chosen_noted(&known, &all).unwrap();
    let starts = plan(&known, &chosen).into_iter();
    let starts = starts.filter(|s| matches!(s, Step::Start(_) | Step::WaitSynced(_)));
    (acts_of(&steps), notes_of(&steps), starts.collect(), notes)
}

#[test]
fn a_forger_is_left_while_an_indexer_holds_its_relays_place_and_no_indexer_is_waited_for() {
    let mut t = Token::new("indexer-holds-relay", "ixheld");
    let (relay, forger, indexer) = (
        t.of(Role::Relay).clone(),
        t.of(Role::Forger).clone(),
        t.of(Role::Indexer).clone(),
    );
    let (r, f, i) = (relay.name(), forger.name(), indexer.name());
    let left = format!("not started: {f}: its relay {r} stays stopped beside {i}");
    // All stopped, the indexer started last: the indexer, and the forger left with a note.
    t.ran(Role::Relay, 1, true);
    t.ran(Role::Forger, 2, true);
    t.ran(Role::Indexer, 3, true);
    let (acts, notes, starts, said) = start_and_restart(&t);
    assert_eq!(acts, [Step::Start(indexer.clone())]);
    assert!(notes.contains(&left), "{notes:?}");
    assert_eq!(starts, [Step::Start(indexer.clone())]);
    assert!(said.contains(&left), "{said:?}");
    // The indexer runs and holds its relay's lock, so the relay reads as running and is no role
    // of its own: still the forger is left, with the note, and no indexer's sync is waited for.
    t.runs(Role::Indexer);
    let (acts, notes, starts, said) = start_and_restart(&t);
    assert_eq!(acts, []);
    assert!(notes.contains(&left), "{notes:?}");
    assert_eq!(starts, [Step::Start(indexer.clone())]);
    assert!(said.contains(&left), "{said:?}");
    // A token without a relay keeps its forger, which drives a relay elsewhere, with no wait.
    t.stop_all();
    t.clear();
    t.ran(Role::Forger, 2, true);
    t.ran(Role::Indexer, 3, true);
    t.runs(Role::Indexer);
    let (acts, _, starts, _) = start_and_restart(&t);
    assert_eq!(acts, [Step::Start(forger.clone())]);
    assert_eq!(
        starts,
        [Step::Start(indexer.clone()), Step::Start(forger.clone())]
    );
    // Control: the relay started last is started, waited for, then the forger.
    t.stop_all();
    t.ran(Role::Relay, 3, true);
    t.ran(Role::Indexer, 1, true);
    let started = [
        Step::Start(relay.clone()),
        Step::WaitSynced(relay.clone()),
        Step::Start(forger.clone()),
    ];
    let (acts, _, starts, _) = start_and_restart(&t);
    assert_eq!(acts, started);
    assert_eq!(starts, started);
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
fn restart_all_never_starts_a_role_stopped_by_another_hand_after_the_plan() {
    let roles = [
        known("heartwood", Role::Relay, true, Some(1)),
        known("heartwood", Role::Forger, true, Some(2)),
    ];
    let steps = plan_restart(&roles);
    // The forger was stopped (moved to another machine) after the plan was read: the relay
    // restarts, the forger does not.
    let forger = name("heartwood", Role::Forger);
    let fake = Fake {
        synced: true,
        already_one: Some(forger.clone()),
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &fake);
    assert_eq!(done, Ok(()));
    assert!(!acts(&fake).contains(&format!("start {forger}")));
    let line = format!("not started: {forger} was stopped before this run stopped it");
    assert!(lines.contains(&line), "{lines:?}");
    // The relay was: it is not started, its forger is left stopped, and the run fails at once.
    let relay = name("heartwood", Role::Relay);
    let fake = Fake {
        synced: true,
        already_one: Some(relay.clone()),
        ..Fake::default()
    };
    let (done, _) = run(&steps, &fake);
    let error = done.unwrap_err();
    assert!(error.contains("was stopped before this run"), "{error}");
    assert!(
        error.contains(&format!("left stopped: {forger}")),
        "{error}"
    );
    assert_eq!(
        acts(&fake),
        [format!("stop {forger}"), format!("stop {relay}")]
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

#[test]
fn a_failed_sync_wait_names_the_forger_only_when_one_follows() {
    let relay = [known("heartwood", Role::Relay, false, Some(10))];
    let with_forger = [
        known("heartwood", Role::Relay, false, Some(10)),
        known("heartwood", Role::Forger, false, Some(11)),
    ];
    let fake = Fake::default();
    let alone = plan_start(&relay, false, true).unwrap();
    let error = run(&alone, &fake).0.unwrap_err();
    assert!(error.contains("not synced after 3s"), "{error}");
    assert!(!error.contains("no forger was started"), "{error}");
    let followed = plan_start(&with_forger, true, true).unwrap();
    let error = run(&followed, &fake).0.unwrap_err();
    assert!(error.contains("not synced after 3s"), "{error}");
    assert!(error.contains("no forger was started"), "{error}");
}

/// A relay whose supervisor has given up on it (it stayed up its first second, then kept failing)
/// is never synced: the wait ends at its first look with the reason of a failed start, not at its
/// timeout, and the forger is not started.
#[test]
fn a_sync_wait_ends_at_once_with_the_reason_when_the_relays_supervisor_has_given_up() {
    let with_forger = [
        known("heartwood", Role::Relay, false, Some(10)),
        known("heartwood", Role::Forger, false, Some(11)),
    ];
    let steps = plan_start(&with_forger, true, true).unwrap();
    let fake = Fake {
        given_up: true,
        ..Fake::default()
    };
    let error = run(&steps, &fake).0.unwrap_err();
    let failed = "heartwood-devnet-relay: it exited at its start (exit status: 1): the P2P server cannot listen: no forger was started";
    assert!(error.contains(failed), "{error}");
    assert!(!error.contains("not synced"), "{error}");
    let acts = acts(&fake);
    let reads = acts.iter().filter(|c| c.starts_with("synced?")).count();
    assert_eq!(reads, 1, "{acts:?}");
    assert!(!acts.contains(&"start heartwood-devnet-forger".to_owned()));
}

#[test]
fn after_a_halt_a_relay_level_with_its_peers_on_an_old_tip_for_a_minute_lets_the_forger_start() {
    let with_forger = [
        known("heartwood", Role::Relay, false, Some(10)),
        known("heartwood", Role::Forger, false, Some(11)),
    ];
    let steps = plan_start(&with_forger, true, true).unwrap();
    // Every relay of a halted network stands at its old tip: the wait takes it as caught up after
    // a minute of reads at one height, and the forger starts.
    let halted = Fake {
        level: Some(4_200),
        ..Fake::default()
    };
    let (done, lines) = run(&steps, &halted);
    assert_eq!(done, Ok(()));
    let line = lines.iter().find(|l| l.starts_with("halted network: "));
    let line = line.expect("the halt is said");
    assert!(line.contains("heartwood-devnet-relay"), "{line}");
    assert!(line.contains("at height 4200"), "{line}");
    let done_acts = acts(&halted);
    let reads = done_acts
        .iter()
        .filter(|c| c.starts_with("synced?"))
        .count();
    assert_eq!(reads, HALT_POLLS as usize);
    assert_eq!(done_acts.last().unwrap(), "start heartwood-devnet-forger");
    // A relay whose height still moves is downloading, not halted: the wait times out as before.
    let climbing = Fake {
        level: Some(4_200),
        climbing: true,
        ..Fake::default()
    };
    let error = run(&steps, &climbing).0.unwrap_err();
    assert!(error.contains("not synced after 3s"), "{error}");
    assert!(error.contains("no forger was started"), "{error}");
    assert!(
        !acts(&climbing)
            .iter()
            .any(|c| c.contains("start heartwood-devnet-forger"))
    );
}

#[test]
fn a_relay_that_serves_no_api_fails_the_wait_at_once_and_without_reading_it() {
    let relay = [known("heartwood", Role::Relay, false, Some(10))];
    let fake = Fake {
        no_api: true,
        ..Fake::default()
    };
    let error = run(&plan_start(&relay, false, true).unwrap(), &fake)
        .0
        .unwrap_err();
    assert!(error.contains("serves no API"), "{error}");
    assert!(error.contains("--no-wait"), "{error}");
    assert!(!acts(&fake).iter().any(|c| c.starts_with("synced?")));
    // A plain `start all` still starts the relay: only the wait fails.
    assert_eq!(acts(&fake), ["start heartwood-devnet-relay"]);
}

#[test]
fn start_all_with_the_forger_refuses_before_starting_anything_when_the_relay_serves_no_api() {
    let with_forger = [
        known("heartwood", Role::Relay, false, Some(10)),
        known("heartwood", Role::Forger, false, Some(11)),
    ];
    let fake = Fake {
        no_api: true,
        ..Fake::default()
    };
    let error = run(&plan_start(&with_forger, true, true).unwrap(), &fake)
        .0
        .unwrap_err();
    assert!(error.contains("serves no API"), "{error}");
    assert!(error.contains("nothing was stopped or started"), "{error}");
    assert!(!error.contains("--no-wait"), "{error}");
    assert!(acts(&fake).is_empty(), "{:?}", acts(&fake));
}

#[test]
fn restart_all_on_a_relay_that_serves_no_api_refuses_before_stopping_anything() {
    let roles = [
        known("heartwood", Role::Relay, true, Some(10)),
        known("heartwood", Role::Forger, true, Some(11)),
    ];
    let fake = Fake {
        no_api: true,
        synced: true,
        ..Fake::default()
    };
    let (done, lines) = run(&plan_restart(&roles), &fake);
    let error = done.unwrap_err();
    assert!(error.contains("serves no API"), "{error}");
    assert!(error.contains("nothing was stopped or started"), "{error}");
    assert!(acts(&fake).is_empty(), "{:?}", acts(&fake));
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn restart_all_of_a_relay_without_a_forger_still_runs_when_it_serves_no_api() {
    let roles = [known("heartwood", Role::Relay, true, Some(10))];
    let fake = Fake {
        no_api: true,
        ..Fake::default()
    };
    let (done, _) = run(&plan_restart(&roles), &fake);
    assert_eq!(done, Ok(()));
    assert_eq!(
        acts(&fake),
        [
            "stop heartwood-devnet-relay",
            "start heartwood-devnet-relay"
        ]
    );
}

#[test]
fn a_timeout_too_long_for_the_clock_neither_panics_nor_is_accepted() {
    let relay = [known("heartwood", Role::Relay, false, Some(10))];
    let steps = plan_start(&relay, false, true).unwrap();
    let fake = Fake {
        synced: true,
        ..Fake::default()
    };
    let mut lines = Vec::new();
    let forever = Duration::from_secs(u64::MAX);
    assert!(execute(&steps, &fake, forever, &mut |l| lines.push(l)).is_ok());
    assert!(parse_duration("5000000000000000h").is_err());
    assert!(parse_duration("169h").unwrap_err().contains("168h"));
    assert_eq!(parse_duration("168h"), Ok(Duration::from_secs(168 * 3600)));
}

#[test]
fn a_record_whose_node_never_came_up_loses_the_relay_or_core_tie_break() {
    let mut errored_core = known("heartwood", Role::Core, false, Some(20));
    errored_core.standing = false;
    let both = [
        known("heartwood", Role::Relay, false, Some(10)),
        errored_core.clone(),
    ];
    let starts = |known: &[Known]| -> Vec<Step> {
        let steps = plan_start(known, true, true).unwrap();
        steps
            .into_iter()
            .filter(|s| matches!(s, Step::Start(_)))
            .collect()
    };
    // The core started later, but never ran: the relay is taken.
    assert_eq!(
        starts(&both),
        [Step::Start(instance("heartwood", Role::Relay))]
    );
    // A relay with a unit and no state at all (no start time) beats it too.
    let mut unit_relay = known("heartwood", Role::Relay, false, None);
    unit_relay.standing = true;
    assert_eq!(
        starts(&[unit_relay.clone(), errored_core.clone()]),
        [Step::Start(instance("heartwood", Role::Relay))]
    );
    // Neither stands: the start times decide as before; both stand: the same.
    unit_relay.standing = false;
    assert_eq!(
        starts(&[unit_relay, errored_core]),
        [Step::Start(instance("heartwood", Role::Core))]
    );
}

#[test]
fn what_start_all_leaves_stopped_is_said_after_the_relay_starts() {
    let known = [
        known("heartwood", Role::Relay, false, Some(1)),
        known("heartwood", Role::Forger, false, Some(2)),
    ];
    let steps = plan_start(&known, false, true).unwrap();
    assert_eq!(notes_of(&steps).len(), 1);
    let at = |pred: fn(&Step) -> bool| steps.iter().position(pred).unwrap();
    assert!(at(|s| matches!(s, Step::Start(_))) < at(|s| matches!(s, Step::Note(_))));
}

#[test]
fn a_forger_whose_unit_would_start_a_stopped_relay_is_refused_unless_the_run_starts_the_relay_first()
 {
    let relay = instance("heartwood", Role::Relay);
    let forger = instance("heartwood", Role::Forger);
    let fake = Fake {
        wants_relay: true,
        synced: true,
        ..Fake::default()
    };
    // Only the forger starts: its unit would start the relay with no wait; nothing is touched.
    let alone = [Step::Stop(forger.clone()), Step::Start(forger.clone())];
    let (done, lines) = run(&alone, &fake);
    let error = done.unwrap_err();
    assert!(
        error.contains("its unit wants heartwood-devnet-relay"),
        "{error}"
    );
    assert!(error.contains("nothing was stopped or started"), "{error}");
    assert!(lines.is_empty());
    assert!(acts(&fake).is_empty());
    // The relay starts first in the run, and is waited for: the forger starts after its sync.
    let with = [
        Step::Start(relay.clone()),
        Step::WaitSynced(relay),
        Step::Start(forger),
    ];
    let (done, _) = run(&with, &fake);
    assert_eq!(done, Ok(()));
    assert_eq!(
        acts(&fake),
        [
            "start heartwood-devnet-relay",
            "synced? heartwood-devnet-relay",
            "start heartwood-devnet-forger"
        ]
    );
}
