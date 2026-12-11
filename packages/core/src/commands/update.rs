//! `heartwood update`: replace this binary with a signed release and restart the roles that run it,
//! as `solar update` did, with Solar's flags in kebab case. It never runs by itself: the operator
//! runs it, and `--yes --restart` makes it run without questions.
//!
//! 1. One update at a time (`<data-root>/update/lock`).
//! 2. The network's signed channel file names the newest release ([`heartwood_update::channel`]);
//!    the release to install is decided from it and from this binary's stamp
//!    ([`crate::RELEASE`], [`heartwood_update::decide`]). `--check` stops here.
//! 3. The release's `SHA256SUMS`, its ML-DSA-65 signature and its archive are fetched over HTTPS
//!    ([`crate::update_fetch`]), or read from `--release-dir`, checked and unpacked under
//!    `<data-root>/update/<tag>/`. The unpacked binary is asked what it is (`version --verbose`:
//!    its release, no features, its store schema).
//! 4. Before anything stops: each role to restart must run this file and pass its start checks,
//!    the new binary must parse its command line (`internal parse-argv`), the version floor in
//!    force must admit the new version, and a store schema change needs `--yes`.
//! 5. The restart ([`heartwood_cli::update_run`]): forgers stopped first, the binary replaced
//!    (the old one kept as `heartwood.prev`), relays started and checked to run the new file, their
//!    sync waited for, forgers started last; a relay that does not come up is rolled back.
//!
//! `--rollback` puts `heartwood.prev` back with the same restart. The roles an update is to restart
//! are kept in `<update dir>/running-before` until they run again, so that a restart that chooses
//! them (`update --rollback --restart` after a failed update) also starts a forger the update left
//! stopped ([`heartwood_cli::update_run::recorded`]).

use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::NETWORK_HELP;
use heartwood_cli::lifecycle::{self, Known, Lifecycle, RunError, parse_duration};
use heartwood_cli::process::Stopped;
use heartwood_cli::recovery::Confirm;
use heartwood_cli::seams::{Instance, Role, StatusRow};
use heartwood_cli::update_run::{self, Mark, Restart, UpdateOps};
use heartwood_kernel::{Clock, SystemClock};
use heartwood_update::channel::Channel;
use heartwood_update::decide::{self, Installed, Step};
use heartwood_update::record::InstalledRecord;
use heartwood_update::staging::{self, DirSource, Source, StagedRelease};
use heartwood_update::swap::{self, InstallRequest, KeepOld};
use heartwood_update::{ReleaseTag, TrustedKeys, facts, hex, sha256_file};

use super::all::{Ops, PassphraseFlags};

/// The flags of `heartwood update`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct Update {
    /// Only say whether a newer release is published; change nothing.
    #[arg(long)]
    pub check: bool,
    /// Install this release (vX.Y.Z-testnet.N) instead of the newest; an older one also needs --yes.
    #[arg(long, value_name = "TAG", value_parser = ReleaseTag::parse, conflicts_with = "check")]
    pub to: Option<ReleaseTag>,
    /// Put the previous binary (heartwood.prev) back, and restart as an update does.
    #[arg(long, conflicts_with_all = ["check", "to", "reinstall", "release_dir"])]
    pub rollback: bool,
    /// Download, check and install the installed release again.
    #[arg(long, conflicts_with_all = ["to", "check"])]
    pub reinstall: bool,
    /// Read the release's files (and the channel file) from this directory instead of downloading.
    #[arg(long, value_name = "DIR")]
    pub release_dir: Option<PathBuf>,
    /// Confirm without asking.
    #[arg(long, short)]
    pub yes: bool,
    /// The same as --yes; it does not choose what is restarted.
    #[arg(long)]
    pub force: bool,
    /// Restart every running role of the tokens on the new binary.
    #[arg(long, conflicts_with_all = ["restart_relay", "restart_forger", "restart_core", "restart_indexer"])]
    pub restart: bool,
    /// Restart the relay (and its running forger: stopped first, started after the relay's sync).
    #[arg(long, alias = "restartRelay")]
    pub restart_relay: bool,
    /// Restart the forger (only one that runs; it starts after its running relay is synced).
    #[arg(long, alias = "restartForger")]
    pub restart_forger: bool,
    /// Restart the core role (and a running forger of its token, as for the relay).
    #[arg(long, alias = "restartCore")]
    pub restart_core: bool,
    /// Restart the indexer.
    #[arg(long, alias = "restartIndexer")]
    pub restart_indexer: bool,
    /// Restart nothing, and ask nothing about it.
    #[arg(long, conflicts_with_all = ["restart", "restart_relay", "restart_forger", "restart_core", "restart_indexer"])]
    pub no_restart: bool,
    /// How long to wait for a relay's sync before its forger starts again: a number with s, m or h.
    #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
    pub sync_timeout: Duration,
    /// The passphrase files of the restarted roles.
    #[command(flatten)]
    pub passphrases: PassphraseFlags,
    /// The tokens whose roles may be restarted (repeat it; `heartwood`, or config.json's, when none
    /// is given).
    #[arg(long = "token", value_name = "TOKEN")]
    pub tokens: Vec<String>,
    /// The network.
    #[arg(long, help = NETWORK_HELP)]
    pub network: Option<String>,
    /// The result as JSON.
    #[arg(long)]
    pub json: bool,
    /// Print nothing but errors and questions.
    #[arg(long, short)]
    pub quiet: bool,
    /// Test builds only: trust this ML-DSA-65 key (DER SubjectPublicKeyInfo) instead of the pinned
    /// release keys.
    #[cfg(feature = "test-program")]
    #[arg(long, hide = true, value_name = "PATH")]
    pub release_key: Option<PathBuf>,
}

/// The commands an update asks of the binary it is about to install.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Internal {
    /// Exit 0 when this binary parses the command line after `--` (the program first), 2 when not.
    ParseArgv {
        /// The command line.
        #[arg(last = true, num_args = 0.., allow_hyphen_values = true)]
        argv: Vec<OsString>,
    },
}

/// Run `command`.
pub fn run_internal(command: Internal) -> ExitCode {
    let Internal::ParseArgv { argv } = command;
    match super::parse(argv) {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.render().to_string().trim_end());
            ExitCode::from(2)
        }
    }
}

/// Run `update`.
pub fn run(update: Update) -> ExitCode {
    let quiet = update.quiet || update.json;
    let mut say = |line: String| super::say(quiet, line);
    match Run::new(update).and_then(|run| run.go(&mut say)) {
        Ok(code) => code,
        Err(error) => crate::exit(Err::<(), _>(error)),
    }
}

/// The exit status of `update --check` when the channel's newest release is older than the
/// installed one: not an update and not a failure, so that a script can tell it from "up to date".
const BEHIND: u8 = 3;

/// Seconds since 1970.
fn now() -> u64 {
    u64::try_from(SystemClock.now_ms() / 1000).unwrap_or(0)
}

/// One run of `update`: its flags, the roles it may restart, where it keeps its files.
struct Run {
    update: Update,
    known: Vec<Known>,
    network: String,
    data_root: PathBuf,
    target: PathBuf,
    keys: TrustedKeys,
}

impl Run {
    fn new(update: Update) -> Result<Run, String> {
        let instances = lifecycle::instances(&update.tokens, update.network.as_deref());
        let instances = instances.map_err(|e| e.to_string())?;
        let first = instances.first().ok_or("no instance")?;
        let network = first.network.clone();
        let data_root = heartwood_cli::instance_index::process_data_root(&first.token);
        let known = lifecycle::known_of(&instances).map_err(|e| e.to_string())?;
        let exe = super::program()?;
        // Test seam: the file a test build replaces, when it is not the running one.
        #[cfg(feature = "test-program")]
        let exe = std::env::var_os("HEARTWOOD_TEST_UPDATE_TARGET").map_or(exe, PathBuf::from);
        // `--check` replaces nothing: a binary the system's package manager installed may ask.
        // Otherwise a file this user cannot replace is refused before anything stops.
        let target = match update.check {
            true => exe,
            false => swap::resolve_target(&exe)
                .and_then(|target| swap::check_writable(&target).map(|()| target))
                .map_err(|e| e.to_string())?,
        };
        let keys = trusted_keys(&update)?;
        Ok(Run {
            update,
            known,
            network,
            data_root,
            target,
            keys,
        })
    }

    fn yes(&self) -> bool {
        self.update.yes || self.update.force
    }

    fn update_dir(&self) -> PathBuf {
        staging::update_dir(&self.data_root)
    }

    /// Where the files of `release` (a tag, or `channel`) come from.
    fn source(&self, release: &str) -> Result<Box<dyn Source>, String> {
        if let Some(dir) = &self.update.release_dir {
            return Ok(Box::new(DirSource(dir.clone())));
        }
        let connect = crate::seed_refresh::web::connect().map_err(|e| e.to_string())?;
        let source =
            crate::update_fetch::HttpsSource::new(connect, crate::update_fetch::RELEASES, release)?;
        Ok(Box::new(source))
    }

    fn go(self, say: &mut dyn FnMut(String)) -> Result<ExitCode, String> {
        if self.update.check {
            return self.check(say);
        }
        self.change(say).map(|()| ExitCode::SUCCESS)
    }

    /// Everything but `--check`: the install, the reinstall and the rollback.
    fn change(self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        let _lock =
            heartwood_update::lock::acquire(&self.update_dir()).map_err(|e| e.to_string())?;
        if self.update.rollback {
            return self.rollback(say);
        }
        let channel = self.channel()?;
        let request = decide::Request {
            to: self.update.to.clone(),
            yes: self.yes(),
            reinstall: self.update.reinstall,
        };
        let (from, tag) = match decide::decide(&channel, &installed(), &request) {
            Ok(Step::UpToDate(tag)) => {
                self.print_json(&format!(r#"{{"installed":"{tag}","up_to_date":true}}"#));
                say(format!("up to date: {tag}"));
                return Ok(());
            }
            Ok(Step::Install { from, to, .. }) => (from, to),
            Err(e) => return Err(e.to_string()),
        };
        if from.is_none() {
            say(format!(
                "installed binary has no release stamp: cannot tell if {tag} is older"
            ));
        }
        let mut source = self.source(tag.as_str())?;
        let keys = &self.keys;
        let staged = staging::stage_release(&self.data_root, &tag, source.as_mut(), keys);
        let staged = staged.map_err(|e| e.to_string())?;
        let done = self.install(&staged, from.as_ref(), say);
        let _ = staged.staging.remove();
        done
    }

    /// The network's channel file, checked.
    fn channel(&self) -> Result<Channel, String> {
        let mut source = self.source("channel")?;
        let channel = Channel::fetch(source.as_mut(), &self.keys, &self.network, now());
        channel.map_err(|e| format!("could not check for updates: {e}"))
    }

    /// `--check`: the newest release against the installed one; exit status [`BEHIND`] when the
    /// channel is behind this binary.
    fn check(&self, say: &mut dyn FnMut(String)) -> Result<ExitCode, String> {
        let channel = self.channel()?;
        let channel = channel.current().map_err(|e| e.to_string())?;
        let installed = crate::RELEASE.unwrap_or("none");
        let (newer, line) = check_line(installed, &channel.newest);
        let (newest, lowest) = (&channel.newest, &channel.lowest_supported);
        self.print_json(&format!(
            r#"{{"network":"{}","installed":"{installed}","newest":"{newest}","lowest_supported":"{lowest}","update_available":{newer}}}"#,
            self.network
        ));
        say(line);
        Ok(match is_behind(installed, &channel.newest) {
            true => ExitCode::from(BEHIND),
            false => ExitCode::SUCCESS,
        })
    }

    /// Say `line` now, as `say` does, from a place that has no `say` (the swap of the binary).
    fn say_now(&self, line: String) {
        super::say(self.update.quiet || self.update.json, line);
    }

    fn print_json(&self, text: &str) {
        if self.update.json {
            println!("{text}");
        }
    }

    /// The staged release checked, the roles' pre-flights made, and the release installed with
    /// its restart.
    fn install(
        &self,
        staged: &StagedRelease,
        from: Option<&ReleaseTag>,
        say: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let binary = &staged.files.binary;
        let text = output(binary, &["version", "--verbose"])?;
        let facts = facts::check_staged(&text, &staged.tag).map_err(|e| e.to_string())?;
        let version = text.lines().next().unwrap_or_default();
        self.floor(version)?;
        self.schema(facts.store_schema)?;
        let tag = &staged.tag;
        let installed = from.map_or("an unstamped binary".to_owned(), ToString::to_string);
        say(format!(
            "update {installed} -> {tag} (signed by the {} release key)",
            staged.signed_by
        ));
        let swap_in = || {
            let request = InstallRequest {
                target: &self.target,
                staged: binary,
                update_dir: &self.update_dir(),
                tag,
                previous_tag: from,
                now: now(),
            };
            swap::install(&request, KeepOld::LinkOrCopy).map_err(|e| e.to_string())?;
            // Said as the binary is replaced, before the roles start on it, not after their restart.
            self.say_now(format!("installed {tag} at {}", self.target.display()));
            Ok(())
        };
        let swap_back = || {
            swap::rollback(&self.target, &self.update_dir(), now())
                .map(drop)
                .map_err(|e| e.to_string())
        };
        let restarted = self.restart(binary, &swap_in, &swap_back, say)?;
        self.print_json(&format!(
            r#"{{"installed":"{tag}","previous":"{installed}","restarted":{restarted:?}}}"#
        ));
        Ok(())
    }

    /// `--rollback`: `heartwood.prev`, checked against `installed.json`, put back with a restart.
    fn rollback(&self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        let refuse = |why: &str| format!("cannot roll back: {why}");
        let record = InstalledRecord::read(&self.update_dir()).map_err(|e| e.to_string())?;
        let record = record.ok_or_else(|| refuse("update has installed nothing here"))?;
        let prev = swap::prev_path(&self.target);
        let wanted = record.prev_sha256.as_deref();
        let hash = sha256_file(&prev).map(|h| hex(&h));
        if !prev.is_file() || wanted.is_none() || hash.as_deref().ok() != wanted {
            return Err(refuse(&format!(
                "{} is missing or does not match the SHA-256 in installed.json",
                prev.display()
            )));
        }
        // The same checks as an install: the version floor in force, the store schema.
        let text = output(&prev, &["version", "--verbose"])?;
        self.floor(text.lines().next().unwrap_or_default())?;
        let facts = facts::parse(&text).unwrap_or_default();
        let schema = facts.get("store_schema").and_then(|s| s.parse().ok());
        schema.map_or(Ok(()), |schema| self.schema(schema))?;
        let back = record
            .previous_tag
            .as_deref()
            .unwrap_or("an unstamped binary");
        say(format!(
            "roll back {} -> {back}",
            record.tag.as_deref().unwrap_or("?")
        ));
        // The binary the rollback replaces is kept, so that a rollback whose restart fails is undone.
        let kept = std::cell::RefCell::new(None);
        let swap_in = || {
            let done = swap::rollback_keeping(&self.target, &self.update_dir(), now());
            done.map(|k| *kept.borrow_mut() = Some(k))
                .map_err(|e| e.to_string())
        };
        let swap_back = || match kept.borrow().as_ref() {
            Some(kept) => (kept.put_back(&self.update_dir())).map_err(|e| e.to_string()),
            None => Err("the binary was not replaced".to_owned()),
        };
        let restarted = self.restart(&prev, &swap_in, &swap_back, say)?;
        say(format!(
            "rolled back to {back} at {}",
            self.target.display()
        ));
        self.print_json(&format!(
            r#"{{"rolled_back_to":"{back}","restarted":{restarted:?}}}"#
        ));
        Ok(())
    }

    /// The roles to restart, their pre-flights against the binary `new`, the question, and the
    /// restart around `swap_in`; the names of the roles restarted.
    fn restart(
        &self,
        new: &Path,
        swap_in: &dyn Fn() -> Result<(), String>,
        swap_back: &dyn Fn() -> Result<(), String>,
        say: &mut dyn FnMut(String),
    ) -> Result<Vec<String>, String> {
        // The roles an earlier update meant to run and left stopped run again with this restart.
        let recorded = update_run::recorded(&self.update_dir());
        let (known, revived) = update_run::revive(&self.known, &recorded);
        let chosen = update_run::chosen(&known, &self.choice(&known)?);
        let ops = Ops {
            passphrases: self.update.passphrases.clone(),
            quiet: self.update.quiet || self.update.json,
        };
        for k in chosen
            .iter()
            .filter(|k| !revived.contains(&k.instance.name()))
        {
            let i = &k.instance;
            update_run::check_program(i, &self.target).map_err(|e| e.to_string())?;
            let argv = node_argv(&ops, i).map_err(|e| e.to_string())?;
            let mut args: Vec<&std::ffi::OsStr> =
                vec!["internal".as_ref(), "parse-argv".as_ref(), "--".as_ref()];
            args.extend(argv.iter().map(OsString::as_os_str));
            if let Err(why) = output(new, &args) {
                return Err(format!(
                    "{}: the new binary refuses its command line: {why}",
                    i.name()
                ));
            }
        }
        let names: Vec<String> = chosen.iter().map(|k| k.instance.name()).collect();
        let kept: Vec<String> = (self.known.iter())
            .filter(|k| k.running && !names.contains(&k.instance.name()))
            .map(|k| k.instance.name())
            .collect();
        let pids: Vec<u32> = chosen
            .iter()
            .flat_map(|k| update_run::pids(&k.instance))
            .collect();
        let others: Vec<String> = (update_run::users_of(&self.target).into_iter())
            .filter(|pid| !pids.contains(pid) && *pid != std::process::id())
            .map(|pid| pid.to_string())
            .collect();
        if !others.is_empty() {
            say(format!(
                "also uses this binary, not restarted: pid {}",
                others.join(", ")
            ));
        }
        if !revived.is_empty() {
            say(format!(
                "ran before the update that failed, stopped since, started again: {}",
                revived.join(", ")
            ));
        }
        say(match names.is_empty() {
            true => "restart: nothing".to_owned(),
            false => format!("restart: {}", names.join(", ")),
        });
        if !self.yes() {
            let asked = std::io::stdin()
                .is_terminal()
                .then(|| std::io::stdin().confirm("go on?"));
            match asked.flatten() {
                Some(true) => {}
                Some(false) => return Err("nothing was changed".to_owned()),
                None => return Err("no terminal to confirm on: pass --yes".to_owned()),
            }
        }
        // Test seam: what the operator does while the question waits (a test has no terminal).
        #[cfg(feature = "test-program")]
        if let Some(line) = std::env::var_os("HEARTWOOD_TEST_AT_QUESTION") {
            let _ = std::process::Command::new("sh")
                .arg("-c")
                .arg(line)
                .status();
        }
        let ops = UpdateRun {
            ops,
            target: &self.target,
            swap_in,
            swap_back,
            mark: std::cell::Cell::new(None),
        };
        // Kept before the first stop, so that a run that dies still leaves what it was to run.
        let intended = [recorded.clone(), names.clone()].concat();
        let dir = self.update_dir();
        update_run::record(&dir, &intended)
            .map_err(|e| format!("{}: {e}: nothing was changed", dir.display()))?;
        let plan = update_run::plan_reviving(&known, &chosen, &revived);
        let done = update_run::execute(&plan, &ops, self.update.sync_timeout, say);
        self.keep_stopped(&recorded, done.as_ref().err(), say);
        done.map_err(|e| e.to_string())?;
        if !kept.is_empty() {
            say(format!(
                "still on the old binary: {} (a crash restart of its supervisor starts the new one)",
                kept.join(", ")
            ));
        }
        Ok(names)
    }

    /// Keep the roles that a run meant to run and that do not run after it (those it left stopped,
    /// and the earlier `recorded` ones it did not start) as the roles a later run starts again,
    /// and say how to start each by hand.
    fn keep_stopped(
        &self,
        recorded: &[String],
        failed: Option<&RunError>,
        say: &mut dyn FnMut(String),
    ) {
        let left = failed.map_or(&[][..], |e| e.left_stopped.as_slice());
        let meant = |k: &&Known| [recorded, left].concat().contains(&k.instance.name());
        let runs = |k: &&Known| {
            heartwood_cli::process::status(&k.instance).is_ok_and(|r| r.status.is_running())
        };
        let stopped: Vec<&Known> = self
            .known
            .iter()
            .filter(meant)
            .filter(|k| !runs(k))
            .collect();
        let names: Vec<String> = stopped.iter().map(|k| k.instance.name()).collect();
        let _ = update_run::record(&self.update_dir(), &names);
        for k in stopped {
            let i = &k.instance;
            say(format!(
                "not running, and it ran before the update: {} (`heartwood start {} --token {} --network {}` starts it; `heartwood update --rollback --restart` starts it on the previous binary)",
                i.name(),
                i.role,
                i.token,
                i.network
            ));
        }
    }

    /// The roles chosen by the restart flags, or by a question per running role (in restart order)
    /// on a terminal; nothing with `--no-restart` or without a terminal.
    fn choice(&self, known: &[Known]) -> Result<Restart, String> {
        let u = &self.update;
        let flags = [
            (u.restart_relay, Role::Relay),
            (u.restart_forger, Role::Forger),
            (u.restart_core, Role::Core),
            (u.restart_indexer, Role::Indexer),
        ];
        let roles: Vec<Role> = flags
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, r)| *r)
            .collect();
        if u.restart || !roles.is_empty() || u.no_restart || !std::io::stdin().is_terminal() {
            return Ok(Restart {
                all: u.restart,
                roles,
            });
        }
        let mut running: Vec<&Known> = known.iter().filter(|k| k.running).collect();
        running.sort_by_key(|k| k.instance.role != Role::Forger);
        let mut roles = Vec::new();
        for k in running {
            let question = format!("restart {} on the new binary?", k.instance.name());
            if std::io::stdin().confirm(&question) == Some(true) {
                roles.push(k.instance.role);
            }
        }
        Ok(Restart { all: false, roles })
    }

    /// Refuse a release whose version the version floor in force on this network refuses; without
    /// the network's files to judge by, refuse unless `--yes`.
    fn floor(&self, version: &str) -> Result<(), String> {
        use heartwood_cli::doctor::seams::NodeView;
        use heartwood_cli::seams::NodeApi;
        let Some(relay) = self.relay() else {
            return self.unless_yes("no relay instance to read the version floor from");
        };
        let height = super::all::api_address(&relay)
            .ok()
            .and_then(|api| super::all::loopback().last_block(api).ok())
            .map_or(u32::MAX, |block| block.height);
        let view = crate::doctor_view::CoreNodeView::from_process();
        let floor = view.floor(&relay, version, height);
        // Test seam: the floor of a network whose files a test cannot have refuses this version.
        #[cfg(feature = "test-program")]
        let floor = match std::env::var("HEARTWOOD_TEST_FLOOR_REFUSES") {
            Ok(refused) => Ok(heartwood_cli::doctor::seams::FloorFacts {
                refused_now: refused == version,
                refused_from: Vec::new(),
            }),
            Err(_) => floor,
        };
        match floor {
            Ok(floor) if floor.refused_now => Err(format!(
                "the version floor in force on {} refuses version {version}: not installed",
                self.network
            )),
            Ok(_) => Ok(()),
            Err(e) => self.unless_yes(&format!("the version floor cannot be read ({e})")),
        }
    }

    /// Warn about, and refuse without `--yes`, a store whose schema is not the new binary's.
    fn schema(&self, new: u32) -> Result<(), String> {
        use heartwood_cli::doctor::seams::NodeView;
        let view = crate::doctor_view::CoreNodeView::from_process();
        let store = self.relay().and_then(|relay| view.relay(&relay).ok());
        let Some(old) = store.and_then(|facts| store_schema(&facts.store_file)) else {
            return Ok(());
        };
        match old == new {
            true => Ok(()),
            false => self.unless_yes(&format!(
                "the store has schema {old} and the new binary reads schema {new}: back up the database first"
            )),
        }
    }

    /// The relay instance of the first token.
    fn relay(&self) -> Option<Instance> {
        let tokens = &self.update.tokens;
        let instances = lifecycle::instances(tokens, Some(&self.network)).ok()?;
        instances.into_iter().find(|i| i.role == Role::Relay)
    }

    fn unless_yes(&self, why: &str) -> Result<(), String> {
        match self.yes() {
            true => {
                eprintln!("warning: {why}");
                Ok(())
            }
            false => Err(format!("{why}: pass --yes to go on")),
        }
    }
}

/// Whether a release `newest` is an update for the `installed` stamp, and the line that says so: a
/// channel whose newest release is older than the installed one says it is behind.
fn check_line(installed: &str, newest: &ReleaseTag) -> (bool, String) {
    let tag = ReleaseTag::parse(installed).ok();
    let newer = tag.as_ref().is_none_or(|tag| newest > tag);
    let line = match tag {
        Some(tag) if *newest < tag => format!(
            "the channel is behind this binary: it names {newest} as the newest and {installed} is installed (nothing to update)"
        ),
        _ if newer => format!("update available: {installed} -> {newest}"),
        _ => format!("up to date: {installed}"),
    };
    (newer, line)
}

/// Whether the channel's `newest` release is older than the `installed` stamp.
fn is_behind(installed: &str, newest: &ReleaseTag) -> bool {
    ReleaseTag::parse(installed).is_ok_and(|tag| *newest < tag)
}

/// What is installed: this binary's release stamp, if it has one.
fn installed() -> Installed {
    match crate::RELEASE.map(ReleaseTag::parse) {
        Some(Ok(tag)) => Installed::Stamped(tag),
        _ => Installed::Unstamped,
    }
}

/// The keys a release must be signed by: the pinned ones (a test build may name its own).
fn trusted_keys(update: &Update) -> Result<TrustedKeys, String> {
    #[cfg(feature = "test-program")]
    if let Some(path) = &update.release_key {
        let der = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let keys = TrustedKeys::from_spki(&[("test", der.as_slice())]);
        return keys.map_err(|e| e.to_string());
    }
    let _ = update;
    TrustedKeys::pinned().map_err(|e| e.to_string())
}

/// The standard output of `program args`, which must exit 0 (its standard error otherwise).
fn output(program: &Path, args: &[impl AsRef<std::ffi::OsStr>]) -> Result<String, String> {
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    match out.status.success() {
        true => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        false => Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
    }
}

/// The command line `instance` restarts with: its unit's `ExecStart` line, or the one its
/// supervisor recorded (with the passphrase file given to update).
fn node_argv(ops: &Ops, instance: &Instance) -> Result<Vec<OsString>, ProcessError> {
    if let Some(unit) = heartwood_cli::systemctl::unit_of(instance)? {
        let text = unit
            .file
            .and_then(|file| std::fs::read_to_string(file).ok());
        let argv = text.as_deref().and_then(update_run::exec_start);
        return Ok(argv
            .unwrap_or_default()
            .into_iter()
            .map(Into::into)
            .collect());
    }
    ops.argv(instance)
}

/// The pid of the running `instance`.
fn pid_of(instance: &Instance) -> Option<u32> {
    heartwood_cli::process::status(instance).ok()?.pid
}

/// The schema number of the SQLite store at `path` (its header's user version), when it has one.
fn store_schema(path: &Path) -> Option<u32> {
    let mut header = [0_u8; 64];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    let magic = header.starts_with(b"SQLite format 3\0");
    let version = header.get(60..64)?.try_into().ok().map(u32::from_be_bytes);
    version.filter(|_| magic)
}

/// The operations of the restart: this binary's role operations, the replacement, and the check
/// of a started process's file.
struct UpdateRun<'a> {
    ops: Ops,
    target: &'a Path,
    swap_in: &'a dyn Fn() -> Result<(), String>,
    swap_back: &'a dyn Fn() -> Result<(), String>,
    /// When the binary was last replaced.
    mark: std::cell::Cell<Option<Mark>>,
}

impl Lifecycle for UpdateRun<'_> {
    fn check_start(&self, instance: &Instance) -> Result<(), ProcessError> {
        self.ops.check_start(instance)
    }

    fn stop(&self, instance: &Instance) -> Result<Stopped, ProcessError> {
        self.ops.stop(instance)
    }

    fn start(&self, instance: &Instance) -> Result<StatusRow, ProcessError> {
        self.ops.start(instance)
    }

    fn synced(&self, instance: &Instance) -> Result<bool, String> {
        self.ops.synced(instance)
    }

    fn sync_unreadable(&self, instance: &Instance) -> Option<String> {
        self.ops.sync_unreadable(instance)
    }

    fn how(&self, instance: &Instance) -> &'static str {
        self.ops.how(instance)
    }

    fn wants_stopped(&self, instance: &Instance) -> Option<Instance> {
        self.ops.wants_stopped(instance)
    }
}

impl UpdateOps for UpdateRun<'_> {
    fn swap(&self) -> Result<(), String> {
        (self.swap_in)()?;
        self.mark.set(Some(Mark::now()));
        Ok(())
    }

    fn swap_back(&self) -> Result<(), String> {
        (self.swap_back)()?;
        self.mark.set(Some(Mark::now()));
        Ok(())
    }

    /// The started role's file, checked for up to ten seconds (its pid may not be written yet):
    /// from its start time and its program, never from the node's own `/proc/<pid>/exe`
    /// ([`update_run::runs_new_file`]).
    fn runs_target(&self, instance: &Instance, pid: Option<u32>) -> Result<(), String> {
        let mark = self.mark.get().ok_or("the binary was not replaced")?;
        let mut last = Err("its process id is not known".to_owned());
        for _ in 0..100 {
            let pid = pid.or_else(|| pid_of(instance));
            last = pid.map_or(last, |pid| {
                update_run::runs_new_file(instance, pid, self.target, mark)
            });
            if last.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_says_when_the_channel_is_behind_the_installed_release() {
        let tag = |t: &str| ReleaseTag::parse(t).unwrap();
        let newest = tag("v0.1.0-testnet.2");
        let says = |installed| check_line(installed, &newest);
        assert!(says("none").0);
        assert_eq!(
            says("v0.1.0-testnet.1").1,
            "update available: v0.1.0-testnet.1 -> v0.1.0-testnet.2"
        );
        assert_eq!(
            says("v0.1.0-testnet.2"),
            (false, "up to date: v0.1.0-testnet.2".to_owned())
        );
        assert!(!is_behind("v0.1.0-testnet.2", &newest) && !is_behind("none", &newest));
        assert!(is_behind("v0.1.0-testnet.3", &newest) && !is_behind("v0.1.0-testnet.1", &newest));
        let (newer, line) = says("v0.1.0-testnet.3");
        assert!(
            !newer && line.starts_with("the channel is behind this binary"),
            "{line}"
        );
    }

    #[test]
    fn the_store_schema_is_the_sqlite_header_user_version() {
        let dir = std::env::temp_dir().join(format!("hw-update-schema-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut header = b"SQLite format 3\0".to_vec();
        header.resize(60, 0);
        header.extend(4_u32.to_be_bytes());
        header.resize(100, 0);
        std::fs::write(dir.join("store.db"), &header).unwrap();
        assert_eq!(store_schema(&dir.join("store.db")), Some(4));
        std::fs::write(dir.join("other"), [0_u8; 100]).unwrap();
        assert_eq!(store_schema(&dir.join("other")), None);
        assert_eq!(store_schema(&dir.join("missing")), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
