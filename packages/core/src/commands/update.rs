//! `heartwood update`: replace this binary with a signed release and restart the roles that run it,
//! as `solar update` did, with Solar's flags in kebab case. It never runs by itself: the operator
//! runs it, and `--yes --restart` makes it run without questions.
//!
//! 1. One update at a time (`<binary>.d/update/lock`).
//! 2. The network's signed channel file names the newest release ([`heartwood_update::channel`]);
//!    the release to install is decided from it and from this binary's stamp
//!    ([`crate::RELEASE`], [`heartwood_update::decide`]). `--check` stops here.
//! 3. The release's `SHA256SUMS`, its ML-DSA-65 signature and its archive are fetched over HTTPS
//!    ([`crate::update_fetch`]), or read from `--release-dir`, checked and unpacked under
//!    `<binary>.d/update/<tag>/`. The unpacked binary is asked what it is (`version --verbose`:
//!    its release, no features, its store schema).
//! 4. Before anything stops: each role to restart must run this file and pass its start checks,
//!    the new binary must parse its command line (`internal parse-argv`), the version floor in
//!    force must admit the new version, and a store schema change needs `--yes`.
//! 5. The restart ([`heartwood_cli::update_run`]): forgers stopped first, the binary replaced
//!    (the old one kept as `heartwood.prev`), relays started and checked to run the new file, their
//!    sync waited for, forgers started last; a relay that does not come up is rolled back.
//!
//! `--rollback` puts `heartwood.prev` back with the same restart.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use heartwood_cli::errors::ProcessError;
use heartwood_cli::instance::NETWORK_HELP;
use heartwood_cli::lifecycle::{self, Known, Lifecycle, parse_duration};
use heartwood_cli::process::Stopped;
use heartwood_cli::recovery::Confirm;
use heartwood_cli::seams::{Instance, Role, StatusRow};
use heartwood_cli::update_run::{self, Mark, Restart, UpdateOps};
use heartwood_database::{Reader, Settings};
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
    crate::exit(Run::new(update).and_then(|run| run.go(&mut say)))
}

/// Seconds since 1970.
fn now() -> u64 {
    u64::try_from(SystemClock.now_ms() / 1000).unwrap_or(0)
}

/// One run of `update`: its flags, the roles it may restart, where it keeps its files.
struct Run {
    update: Update,
    known: Vec<Known>,
    network: String,
    profiles: Vec<Instance>,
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
        let known = lifecycle::known_of(&instances).map_err(|e| e.to_string())?;
        // Relay, core and indexer share a chain store within a profile. Check the path once
        // even when the profile is stopped and has no supervisor history.
        let profiles = instances
            .into_iter()
            .filter(|i| i.role == Role::Relay)
            .collect();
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
            profiles,
            data_root: target.with_added_extension("d"),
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

    fn go(self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        if self.update.check {
            return self.check(say);
        }
        // Keep the lock and record beside the resolved executable, just like its .prev.
        // Refuse a pre-existing directory that others can redirect or write to.
        let uid = self.target.metadata().map_err(|e| e.to_string())?.uid();
        for path in [&self.data_root, &self.update_dir()] {
            if path.try_exists().map_err(|e| e.to_string())? {
                let meta = path.symlink_metadata().map_err(|e| e.to_string())?;
                if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
                    return Err(format!("{}: expected a private directory", path.display()));
                }
            }
        }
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

    /// `--check`: the newest release against the installed one.
    fn check(&self, say: &mut dyn FnMut(String)) -> Result<(), String> {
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
        Ok(())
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
        self.schema(Some(facts.store_schema))?;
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
            swap::install(&request, KeepOld::LinkOrCopy)
                .map(drop)
                .map_err(|e| e.to_string())
        };
        let swap_back = || {
            swap::rollback(&self.target, &self.update_dir(), now())
                .map(drop)
                .map_err(|e| e.to_string())
        };
        let restarted = self.restart(binary, &swap_in, &swap_back, say)?;
        say(format!("installed {tag} at {}", self.target.display()));
        self.print_json(&format!(
            r#"{{"installed":"{tag}","previous":"{installed}","restarted":{restarted:?}}}"#
        ));
        Ok(())
    }

    /// On the first rollback after an older updater installed this binary, accept a selected
    /// profile's record only if both the installed and previous files match it.
    fn legacy_record(&self) -> Result<Option<InstalledRecord>, String> {
        let current = hex(&sha256_file(&self.target).map_err(|e| e.to_string())?);
        let previous = sha256_file(&swap::prev_path(&self.target))
            .ok()
            .map(|sha| hex(&sha));
        for profile in &self.profiles {
            let root = heartwood_cli::instance_index::process_data_root(&profile.token);
            let record =
                InstalledRecord::read(&staging::update_dir(&root)).map_err(|e| e.to_string())?;
            if let Some(r) = record
                && r.sha256 == current
                && previous.is_some()
                && r.prev_sha256 == previous
            {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// `--rollback`: `heartwood.prev`, checked against `installed.json`, put back with a restart.
    fn rollback(&self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        let refuse = |why: &str| format!("cannot roll back: {why}");
        let shared = InstalledRecord::read(&self.update_dir()).map_err(|e| e.to_string())?;
        let legacy = shared.is_none();
        let record = match shared {
            Some(record) => record,
            None => self
                .legacy_record()?
                .ok_or_else(|| refuse("update has installed nothing here"))?,
        };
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
        self.schema(schema)?;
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
            if legacy {
                record
                    .write(&self.update_dir())
                    .map_err(|e| e.to_string())?;
            }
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
        let chosen = self.choice();
        let ops = Ops {
            passphrases: self.update.passphrases.clone(),
            quiet: self.update.quiet || self.update.json,
        };
        for k in &chosen {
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
        say(match names.is_empty() {
            true => "restart: nothing".to_owned(),
            false => format!("restart: {}", names.join(", ")),
        });
        for k in self
            .known
            .iter()
            .filter(|k| k.instance.role == Role::Forger && !k.running)
        {
            say(format!(
                "{} is not running: update leaves it stopped",
                k.instance.name()
            ));
        }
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
        let plan = update_run::plan(&self.known, &chosen);
        update_run::execute(&plan, &ops, self.update.sync_timeout, say)
            .map_err(|e| e.to_string())?;
        if !kept.is_empty() {
            say(format!(
                "still on the old binary: {} (a crash restart of its supervisor starts the new one)",
                kept.join(", ")
            ));
        }
        Ok(names)
    }

    /// The instances chosen by restart flags or individually at the terminal.
    fn choice(&self) -> Vec<Known> {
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
            return update_run::chosen(
                &self.known,
                &Restart {
                    all: u.restart,
                    roles,
                },
            );
        }
        update_run::chosen_by(&self.known, |instance| {
            let question = format!("restart {} on the new binary?", instance.name());
            std::io::stdin().confirm(&question) == Some(true)
        })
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
    fn schema(&self, new: Option<u32>) -> Result<(), String> {
        let mut warnings = Vec::new();
        let stores: std::collections::BTreeSet<_> = self
            .profiles
            .iter()
            .map(|i| Settings::in_data_dir(&i.paths.data).path)
            .collect();
        for path in stores {
            let name = path.display();
            if !path.try_exists().map_err(|e| format!("{name}: {e}"))? {
                continue;
            }
            let old = Reader::store_version(&Settings { path: path.clone() })
                .map_err(|e| format!("{name}: cannot check the store schema: {e}"))?;
            let compatibility = match new {
                Some(version) if old == i64::from(version) => continue,
                Some(version) => format!("the new binary reads schema {version}"),
                None => "the previous binary has no usable store_schema".to_owned(),
            };
            warnings.push(format!(
                "{name}: the store has schema {old} and {compatibility}: back up the database first"
            ));
        }
        if warnings.is_empty() {
            return Ok(());
        }
        self.unless_yes(&warnings.join("\n"))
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
    fn forger_start_command(&self, instance: &Instance) -> String {
        let unit = heartwood_cli::systemctl::unit_of(instance).ok().flatten();
        update_run::forger_start_command(
            instance,
            unit.as_ref(),
            self.ops.passphrases.passphrase_file.as_deref(),
        )
    }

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
        let (newer, line) = says("v0.1.0-testnet.3");
        assert!(
            !newer && line.starts_with("the channel is behind this binary"),
            "{line}"
        );
    }

    #[test]
    fn supervisor_preflight_keeps_or_overrides_the_recorded_path_by_role() {
        use heartwood_cli::instance::{InstanceFlags, resolve};

        let guide = include_str!("../../../../docs/operating.md");
        let row = guide
            .lines()
            .find(|line| {
                line.starts_with("| `--passphrase-file PATH`, `--relay-passphrase-file PATH`")
            })
            .unwrap();
        assert!(row.contains("`--passphrase-file` overrides the saved path for forgers and cores"));
        assert!(row.contains("`--relay-passphrase-file` overrides it for relays and indexers"));
        assert!(row.contains("Systemd uses the path in the unit"));
        let dir = std::env::temp_dir().join(format!("hw-update-files-{}", std::process::id()));
        let flags = InstanceFlags {
            token: Some("update-files".into()),
            network: Some("devnet".into()),
        };
        for role in Role::ALL {
            let instance = resolve(role, &flags, &|_| None, &dir, &dir).unwrap();
            std::fs::create_dir_all(instance.run_dir()).unwrap();
            let state = serde_json::json!({
                "name": instance.name(), "status": "stopped", "supervisorPid": 1,
                "argv": [std::env::current_exe().unwrap(), role.name(), "run", "--passphrase-file=/saved"],
                "restarts": 0, "unstable": 0, "version": "0.1.0",
            });
            std::fs::write(instance.state_path(), state.to_string()).unwrap();
            for (forger, relay) in [(false, false), (true, false), (false, true), (true, true)] {
                let mut words = vec!["heartwood", "update"];
                if forger {
                    words.extend(["--passphrase-file", "/explicit-forger"]);
                }
                if relay {
                    words.extend(["--relay-passphrase-file", "/explicit-relay"]);
                }
                let command =
                    crate::commands::parse(words.into_iter().map(Into::into).collect()).unwrap();
                let crate::commands::Command::Update(update) = command else {
                    panic!()
                };
                let ops = Ops {
                    passphrases: update.passphrases,
                    quiet: true,
                };
                let argv = node_argv(&ops, &instance).unwrap();
                let expected = match role {
                    Role::Forger | Role::Core if forger => "/explicit-forger",
                    Role::Relay | Role::Indexer if relay => "/explicit-relay",
                    _ => "/saved",
                };
                assert_eq!(
                    lifecycle::flag_value(&argv, "--passphrase-file"),
                    Some(expected.into())
                );
                assert_eq!(
                    argv.iter()
                        .filter(|v| v.to_string_lossy().starts_with("--passphrase-file"))
                        .count(),
                    1
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_preflight_reads_sqlite_and_does_not_create_or_repair_a_file() {
        let dir = std::env::temp_dir().join(format!("hw-update-schema-{}", std::process::id()));
        let settings = Settings::in_data_dir(&dir);
        assert!(Reader::store_version(&settings).is_err());
        assert!(!settings.path.exists());
        drop(heartwood_database::Database::open(&settings).unwrap());
        assert_eq!(
            Reader::store_version(&settings).unwrap(),
            i64::from(heartwood_database::SCHEMA_VERSION)
        );
        std::fs::write(&settings.path, [0_u8; 100]).unwrap();
        assert!(Reader::store_version(&settings).is_err());
        assert_eq!(std::fs::read(&settings.path).unwrap(), [0_u8; 100]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
