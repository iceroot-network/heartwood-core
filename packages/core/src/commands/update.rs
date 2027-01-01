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
//!    its release, no features, its store schema and, since it is stated, its index schema).
//! 4. Before anything stops: each role to restart must run this file and pass its start checks,
//!    the new binary must parse its command line (`internal parse-argv`, which also refuses a
//!    start whose `app.json` the new binary would refuse for a package listed twice in a profile
//!    or for its peer-to-peer options, such as an address range in `whitelist`, so that the update
//!    of a role that runs with such a file stops here), the version floor in
//!    force must admit the new version, and a store or index schema change needs `--yes`. An
//!    indexer whose index the binary to be run does not read, or whose index cannot be read, is
//!    left as it is and named, and the other roles go on (`unread_index`).
//! 5. The restart ([`heartwood_cli::update_run`]): forgers stopped first, the binary replaced
//!    (the old one kept as `heartwood.prev`), relays started and checked to run the new file, their
//!    sync waited for, forgers started last; a relay that does not come up is rolled back.
//!
//! `--rollback` puts `heartwood.prev` back with the same restart.

use std::ffi::OsString;
use std::fs;
use std::io::IsTerminal;
use std::io::stdin;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use clap::{Args, Subcommand};
use heartwood_cli::instance::NETWORK_HELP;
use heartwood_cli::lifecycle::{self, Known, Lifecycle, parse_duration};
use heartwood_cli::recovery::Confirm;
use heartwood_cli::seams::{Instance, Role};
use heartwood_cli::update_run::{self, Mark, Restart, UpdateOps};
use heartwood_crypto::managers::config::SEALING_HEIGHT;
use heartwood_database::{Reader, Settings};
use heartwood_kernel::{Clock, SystemClock};
use heartwood_update::channel::Channel;
use heartwood_update::decide::{self, Installed, Step};
use heartwood_update::record::{InstalledRecord, SEEN_NAME, SeenChannels};
use heartwood_update::staging::{self, DirSource, Source, StagedRelease};
use heartwood_update::swap::{self, InstallRequest, KeepOld};
use heartwood_update::{ReleaseTag, TrustedKeys, UpdateError, facts, hex, sha256_file};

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
    /// Confirm the update without prompts. Never authorize a chain rollback.
    #[arg(long, short)]
    pub yes: bool,
    /// The same as --yes; it does not choose what is restarted.
    #[arg(long)]
    pub force: bool,
    /// Restart running roles and start compatible stopped roles, including forgers.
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
    /// Check the stopped store against this release and offer a guarded rollback.
    OfferRollback(super::snapshot::RollbackFlags),
    /// Exit 0 when this binary parses the command line after `--` (the program first), 2 when not,
    /// or when it is a role's start or run whose `app.json` lists a package twice in a profile or
    /// holds peer-to-peer options that a relay or core refuses (this binary would not start it).
    ParseArgv {
        /// The command line.
        #[arg(last = true, num_args = 0.., allow_hyphen_values = true)]
        argv: Vec<OsString>,
    },
}

/// Run `command`.
pub fn run_internal(command: Internal) -> ExitCode {
    let argv = match command {
        Internal::ParseArgv { argv } => argv,
        Internal::OfferRollback(flags) if stdin().is_terminal() => {
            return super::snapshot::run_with(flags, Some(&mut stdin()));
        }
        Internal::OfferRollback(_) => return ExitCode::FAILURE,
    };
    match super::parse(argv) {
        Ok(command) => match app_refusal(&command) {
            None => ExitCode::SUCCESS,
            Some(why) => {
                eprintln!("{why}");
                ExitCode::from(2)
            }
        },
        Err(error) => {
            eprintln!("{}", error.render().to_string().trim_end());
            ExitCode::from(2)
        }
    }
}

/// The role and the instance of the start or run of a role that `command` is, if it is one.
fn started(command: &super::Command) -> Option<(Role, heartwood_cli::instance::InstanceFlags)> {
    use super::Command as C;
    use super::core::CoreCommand as Co;
    use super::forger::{ForgerCommand as F, run_instance};
    use super::indexer::IndexerCommand as I;
    use super::relay::RelayCommand as R;
    Some(match command {
        C::Relay(R::Run(run)) => (Role::Relay, run.instance()),
        C::Relay(R::Start(start)) => (Role::Relay, start.run.instance()),
        C::Core(Co::Run(run)) => (Role::Core, run.relay.instance()),
        C::Core(Co::Start(start)) => (Role::Core, start.run.relay.instance()),
        C::Forger(F::Run(run)) => (Role::Forger, run_instance(run)),
        C::Forger(F::Start(start)) => (Role::Forger, run_instance(&start.run)),
        C::Indexer(I::Run(run)) => (Role::Indexer, run.instance()),
        C::Indexer(I::Start(start)) => (Role::Indexer, start.run.instance()),
        _ => return None,
    })
}

/// For `internal parse-argv`: the refusal of a role's start `command` whose `app.json` lists a
/// package twice in a profile, which this binary refuses to start since 0.2.3 (the relay read
/// the last entry, the forger the first), or whose peer-to-peer options a relay or core refuses,
/// such as an address range in `whitelist` or `blacklist`, which 0.2.1 started with. An earlier
/// binary that updates to this one asks before anything stops, so a role that runs with such a
/// file is left running and the text says what to change. The options are read without the
/// variables, which the role's own start may see otherwise. Any other trouble with the file is
/// left to that start.
fn app_refusal(command: &super::Command) -> Option<String> {
    use crate::config::Package;
    use heartwood_kernel::config::{Env, Role as Profile, app};
    let (role, flags) = started(command)?;
    let env = |name: &str| std::env::var(name).ok();
    let (home, cwd) = (std::env::home_dir(), std::env::current_dir());
    let (home, cwd) = (home.unwrap_or_default(), cwd.unwrap_or_default());
    let instance = heartwood_cli::instance::resolve(role, &flags, &env, &home, &cwd).ok()?;
    let profile = match role {
        Role::Relay => Profile::Relay,
        Role::Forger => Profile::Forger,
        Role::Core => Profile::Core,
        Role::Indexer => Profile::Indexer,
    };
    let why = match app::load(&instance.paths.config, profile) {
        Err(twice @ app::AppConfigError::Twice { .. }) => twice.to_string(),
        Ok(app) if matches!(role, Role::Relay | Role::Core) => {
            let named = |p: &&app::PluginEntry| Package::named(&p.package) == Some(Package::P2p);
            let entry = app.plugins.iter().find(named)?;
            let refused = crate::options::p2p(&entry.options, &Env::default()).err()?;
            format!("{refused}: correct it")
        }
        _ => return None,
    };
    Some(format!(
        "{}: {why}, then run the update again: this release does not start the {} with that file; nothing was stopped",
        instance.paths.config.join("app.json").display(),
        role.name()
    ))
}

/// Run `update`.
pub fn run(update: Update) -> ExitCode {
    let quiet = update.quiet || update.json;
    let mut say = |line: String| super::say(quiet, line);
    crate::exit(Run::new(update).and_then(|run| run.go(&mut say)))
}

fn message(e: impl std::fmt::Display) -> String {
    e.to_string()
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
        let instances = instances.map_err(message)?;
        let network = instances.first().ok_or("no instance")?.network.clone();
        let known = lifecycle::known_of(&instances).map_err(message)?;
        // Relay, core and indexer share a chain store within a profile. Check the path once
        // even when the profile is stopped and has no supervisor history.
        let relays = instances.into_iter().filter(|i| i.role == Role::Relay);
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
                .map_err(message)?,
        };
        let keys = trusted_keys(&update)?;
        Ok(Run {
            update,
            known,
            network,
            profiles: relays.collect(),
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
        let connect = crate::seed_refresh::web::connect().map_err(message)?;
        use crate::update_fetch::{HttpsSource, RELEASES};
        let source = HttpsSource::new(connect, RELEASES, release)?;
        Ok(Box::new(source))
    }

    fn go(self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        if self.update.check {
            return self.check(say);
        }
        // Keep the lock and record beside the resolved executable, just like its .prev.
        // Refuse a pre-existing directory that others can redirect or write to.
        let uid = self.target.metadata().map_err(message)?.uid();
        for path in [&self.data_root, &self.update_dir()] {
            if path.try_exists().map_err(message)? && !private_dir(path, uid) {
                return Err(format!("{}: expected a private directory", path.display()));
            }
        }
        let _lock = heartwood_update::lock::acquire(&self.update_dir()).map_err(message)?;
        if self.update.rollback {
            return self.rollback(say);
        }
        let channel = self.channel()?;
        let request = decide::Request {
            to: self.update.to.clone(),
            yes: self.yes(),
            reinstall: self.update.reinstall,
        };
        let decided = decide::decide(&channel, &installed(), &request);
        let (step, behind) = plain_step(decided, request.to.is_none())?;
        let (from, tag) = match step {
            Step::UpToDate(tag) => {
                let u = &self.update;
                // A role flag names a running role to restart, on the current release too.
                let named = u.restart_relay || u.restart_forger || u.restart_core;
                if u.restart || named || u.restart_indexer {
                    let index = index_schema(&output(&self.target, &["version", "--verbose"])?);
                    let none = || Ok::<(), String>(());
                    self.restart(&self.target, index, &none, &none, &none, say)?;
                } else {
                    self.name_stopped(&[], &[], say);
                }
                self.print_json(&format!(r#"{{"installed":"{tag}","up_to_date":true}}"#));
                say(behind.unwrap_or_else(|| format!("up to date: {tag}")));
                return Ok(());
            }
            Step::Install { from, to, .. } => (from, to),
        };
        if from.is_none() {
            say(format!(
                "installed binary has no release stamp: cannot tell if {tag} is older"
            ));
        }
        let mut source = self.source(tag.as_str())?;
        let staged = staging::stage_release(&self.data_root, &tag, source.as_mut(), &self.keys);
        let staged = staged.map_err(message)?;
        // Its runtime's threads are gone before the first stop: a signal held there ([`Run::restart`])
        // could otherwise still end the process through one of them.
        drop(source);
        let done = self.install(&staged, from.as_ref(), say);
        let _ = staged.staging.remove();
        done
    }

    /// The network's channel file, checked, and refused when it was issued before the newest one
    /// accepted here (`channel-seen.json`), which a newer one replaces. A record that is missing,
    /// damaged or cannot be read is a warning and is written anew; `--check` writes it only where an
    /// update has made the private directories. Writing it never stops the run.
    fn channel(&self) -> Result<Channel, String> {
        let mut source = self.source("channel")?;
        let channel = Channel::fetch(source.as_mut(), &self.keys, &self.network, now());
        let channel = channel.map_err(|e| format!("could not check for updates: {e}"))?;
        let dir = self.update_dir();
        let file = dir.join(SEEN_NAME).display().to_string();
        let mut seen = SeenChannels::read(&dir).unwrap_or_else(|e| {
            eprintln!("warning: {file} cannot be read ({e}): it is written anew");
            SeenChannels::default()
        });
        let changed = match seen.admit(&channel) {
            Err(e @ UpdateError::ChannelOlder { .. }) => {
                return Err(format!(
                    "could not check for updates: {e}. The newest file accepted is recorded in {file}: check where the channel file comes from (a `--release-dir` copy may be behind) and run again once it is current; delete that file only if you know the older channel file is the right one"
                ));
            }
            changed => changed.unwrap_or(false),
        };
        let private = || {
            let mine = |uid| [&self.data_root, &dir].iter().all(|p| private_dir(p, uid));
            self.target.metadata().is_ok_and(|meta| mine(meta.uid()))
        };
        if changed
            && (!self.update.check || private())
            && let Err(e) = seen.write(&dir)
        {
            eprintln!("warning: {e}: the newest channel file accepted is not remembered");
        }
        Ok(channel)
    }

    /// `--check`: the newest release against the installed one.
    fn check(&self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        let channel = self.channel()?;
        let channel = channel.current().map_err(message)?;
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
            super::say(false, text.to_owned());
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
        let facts = facts::check_staged(&text, &staged.tag).map_err(message)?;
        let version = text.lines().next().unwrap_or_default();
        self.floor(version)?;
        self.schema(Some(facts.store_schema))?;
        let tag = &staged.tag;
        let installed = from.map_or("an unstamped binary", ReleaseTag::as_str);
        say(format!(
            "update {installed} -> {tag} (signed by the {} release key)",
            staged.signed_by
        ));
        let dir = self.update_dir();
        let target = &self.target;
        let request = || InstallRequest {
            target,
            staged: binary,
            update_dir: &dir,
            tag,
            previous_tag: from,
            now: now(),
        };
        // The copy beside the binary is made before anything stops: a disk without room for it
        // refuses the update with the roles running on.
        let new = std::cell::RefCell::new(None);
        let write = || {
            let file = swap::write_beside(&request());
            let refused = |e| format!("the binary was not replaced: {e}: nothing was stopped");
            *new.borrow_mut() = Some(file.map_err(refused)?);
            Ok(())
        };
        // The earlier `heartwood.prev` and record are kept until the run ends, so that undoing a
        // failed restart puts them back too and `update --rollback` still works.
        let swapped = std::cell::RefCell::new(None);
        let swap_in = || {
            // The offer that runs the staged binary is over: the staged files make room for the swap.
            let _ = staged.staging.remove();
            let new = new.borrow();
            let new = new.as_ref().ok_or("the new binary was not written")?;
            let done = swap::install_written(&request(), KeepOld::LinkOrCopy, new);
            done.map(|i| *swapped.borrow_mut() = Some(i))
                .map_err(message)
        };
        let swap_back = || match swapped.borrow().as_ref() {
            Some(swapped) => swapped.put_back(&dir).map_err(message),
            None => Err("the binary was not replaced".to_owned()),
        };
        let index = index_schema(&text);
        let restarted = self.restart(binary, index, &write, &swap_in, &swap_back, say)?;
        say(format!("installed {tag} at {}", self.target.display()));
        self.print_json(&format!(
            r#"{{"installed":"{tag}","previous":"{installed}","restarted":{restarted:?}}}"#
        ));
        Ok(())
    }

    /// On the first rollback after an older updater installed this binary, accept a selected
    /// profile's record only if both the installed and previous files match it.
    fn legacy_record(&self) -> Result<Option<InstalledRecord>, String> {
        let current = hex(&sha256_file(&self.target).map_err(message)?);
        let Ok(hash) = sha256_file(&swap::prev_path(&self.target)) else {
            return Ok(None);
        };
        let previous = Some(hex(&hash));
        for profile in &self.profiles {
            let root = heartwood_cli::instance_index::process_data_root(&profile.token);
            let record = InstalledRecord::read(&staging::update_dir(&root)).map_err(message)?;
            let matches = |r: &InstalledRecord| r.sha256 == current && r.prev_sha256 == previous;
            if record.as_ref().is_some_and(matches) {
                return Ok(record);
            }
        }
        Ok(None)
    }

    /// `--rollback`: `heartwood.prev`, checked against `installed.json`, put back with a restart.
    fn rollback(&self, say: &mut dyn FnMut(String)) -> Result<(), String> {
        let refuse = |why: &str| format!("cannot roll back: {why}");
        let dir = self.update_dir();
        let shared = InstalledRecord::read(&dir).map_err(message)?;
        let legacy = shared.is_none();
        let found = if legacy {
            self.legacy_record()?
        } else {
            shared
        };
        let record = found.ok_or_else(|| refuse("update has installed nothing here"))?;
        let prev = swap::prev_path(&self.target);
        // A rollback broken off between its record and its rename is finished.
        let unfinished = swap::rollback_unfinished(&self.target, &record);
        let wanted = record.prev_sha256.as_deref();
        let hash = sha256_file(&prev).map(|h| hex(&h));
        if !unfinished && (!prev.is_file() || wanted.is_none() || hash.as_deref().ok() != wanted) {
            return Err(refuse(&format!(
                "{} is missing or does not match the SHA-256 in installed.json",
                prev.display()
            )));
        }
        // The binary in place must be the one the record names: one installed by hand since would
        // be replaced, and then deleted, under the record's name.
        let current = sha256_file(&self.target)
            .map(|h| hex(&h))
            .map_err(message)?;
        if !unfinished && current != record.sha256 {
            let tag = record.tag.as_deref().unwrap_or("an unstamped binary");
            return Err(refuse(&format!(
                "{} is not the binary update installed (installed.json names {tag}); install the release you want with `heartwood update --to <tag>`",
                self.target.display()
            )));
        }
        // The same checks as an install: the version floor in force, the store schema.
        let text = output(&prev, &["version", "--verbose"])?;
        self.floor(text.lines().next().unwrap_or_default())?;
        let facts = facts::parse(&text).unwrap_or_default();
        let schema = facts.get("store_schema").and_then(|s| s.parse().ok());
        self.schema(schema)?;
        // A broken-off rollback's record already names the release it goes back to.
        let previous = match unfinished {
            true => record.tag.as_deref(),
            false => record.previous_tag.as_deref(),
        };
        let back = previous.unwrap_or("an unstamped binary");
        match unfinished {
            true => say(format!("finish the rollback to {back}")),
            false => say(format!(
                "roll back {} -> {back}",
                record.tag.as_deref().unwrap_or("?")
            )),
        }
        // The binary the rollback replaces is kept, so that a rollback whose restart fails is undone.
        let kept = std::cell::RefCell::new(None);
        let swap_in = || {
            if legacy {
                record.write(&dir).map_err(message)?;
            }
            let done = swap::rollback_keeping(&self.target, &dir, now());
            done.map(|k| *kept.borrow_mut() = Some(k)).map_err(message)
        };
        let swap_back = || match kept.borrow().as_ref() {
            Some(kept) => kept.put_back(&dir).map_err(message),
            None => Err("the binary was not replaced".to_owned()),
        };
        let index = index_schema(&text);
        let restarted = self.restart(&prev, index, &|| Ok(()), &swap_in, &swap_back, say)?;
        let target = self.target.display();
        say(format!("rolled back to {back} at {target}"));
        self.print_json(&format!(
            r#"{{"rolled_back_to":"{back}","restarted":{restarted:?}}}"#
        ));
        Ok(())
    }

    /// The roles to restart, their pre-flights against the binary `new` (which reads index schema
    /// `index`), the question, `ready` (what is made before anything stops), and the restart around
    /// `swap_in`; the names of the roles restarted.
    fn restart(
        &self,
        new: &Path,
        index: u32,
        ready: &dyn Fn() -> Result<(), String>,
        swap_in: &dyn Fn() -> Result<(), String>,
        swap_back: &dyn Fn() -> Result<(), String>,
        say: &mut dyn FnMut(String),
    ) -> Result<Vec<String>, String> {
        let current = new == self.target;
        // An index that `new` does not read: an install needs --yes for it, as for a store; one
        // that cannot be read is a warning only, since no role but an indexer reads it.
        let mut unread = Vec::new();
        let mut refused = Vec::new();
        for profile in &self.profiles {
            let Some((line, read)) = unread_index(&self.known, profile, index, "the new binary")
            else {
                continue;
            };
            unread.push(profile);
            match read && !current {
                true => refused.push(line),
                false => super::tell(format!("warning: {line}")),
            }
        }
        if !refused.is_empty() {
            self.unless_yes(&refused.join("\n"))?;
        }
        let (mut chosen, notes) = self.choice(current)?;
        // Its indexer is left as it is, running or stopped; the other roles go on.
        let same = |k: &Known, p: &&Instance| {
            k.instance.token == p.token && k.instance.network == p.network
        };
        chosen.retain(|k| k.instance.role != Role::Indexer || !unread.iter().any(|p| same(k, p)));
        // The roles left as they are, and why: said even when nothing is restarted.
        notes.iter().cloned().for_each(&mut *say);
        if current {
            // `--restart` on the current release starts only stopped roles; a role flag restarts
            // the running role it names while that role runs an earlier build ([`Run::choice`]).
            if self.update.restart {
                chosen.retain(|k| !k.running);
            }
            if chosen.is_empty() {
                return Ok(Vec::new());
            }
        }
        let ops = Ops {
            passphrases: self.update.passphrases.clone(),
            quiet: self.update.quiet || self.update.json,
        };
        for k in &chosen {
            let i = &k.instance;
            update_run::check_program(i, &self.target).map_err(message)?;
            let argv = update_run::restart_argv(i, ops.file(i)).map_err(message)?;
            let mut args = vec!["internal".into(), "parse-argv".into(), "--".into()];
            args.extend(argv);
            let name = i.name();
            output(new, &args)
                .map_err(|why| format!("{name}: the new binary refuses its command line: {why}"))?;
        }
        let names: Vec<String> = chosen.iter().map(|k| k.instance.name()).collect();
        let chain = |k: &Known| matches!(k.instance.role, Role::Relay | Role::Core);
        let unchanged = self.known.iter().filter(|k| !chosen.contains(k));
        let running = unchanged.filter(|k| k.running && !current);
        let kept: Vec<_> = running.map(|k| k.instance.name()).collect();
        let pids = chosen.iter().flat_map(|k| update_run::pids(&k.instance));
        let pids: Vec<_> = pids.collect();
        let others: Vec<String> = (update_run::users_of(&self.target).into_iter())
            .filter(|pid| !pids.contains(pid) && *pid != std::process::id())
            .map(|pid| pid.to_string())
            .collect();
        if !others.is_empty() {
            let pids = others.join(", ");
            say(format!("also uses this binary, not restarted: pid {pids}"));
        }
        let list = names.join(", ");
        let shown = if list.is_empty() { "nothing" } else { &list };
        say(format!("restart: {shown}"));
        self.name_stopped(&chosen, &notes, say);
        if !self.yes() {
            let asked = stdin().is_terminal().then(|| stdin().confirm("go on?"));
            match asked.flatten() {
                Some(true) => {}
                Some(false) => return Err("nothing was changed".to_owned()),
                None => return Err("no terminal to confirm on: pass --yes".to_owned()),
            }
        }
        // Test seam: what the operator does while the question waits (a test has no terminal).
        #[cfg(feature = "test-program")]
        if let Some(line) = std::env::var_os("HEARTWOOD_TEST_AT_QUESTION") {
            let _ = Command::new("sh").arg("-c").arg(line).status();
        }
        ready()?;
        let prepare = || {
            for profile in &self.profiles {
                retire_copies(profile)?;
            }
            // Only the signed candidate knows its milestones. Never infer a height from logs. On
            // the current release nothing is stopped yet, and the offer takes the locks of every
            // role of the token: it is made only when none of them runs.
            let runs = |p: &Instance| {
                self.known
                    .iter()
                    .any(|k| k.running && k.instance.token == p.token)
            };
            if let [profile] = self.profiles.as_slice()
                && !self.update.rollback
                && !self.yes()
                && !self.update.json
                && chosen.iter().any(chain)
                && !(current && runs(profile))
                && Settings::in_data_dir(&profile.paths.data).path.is_file()
                && SEALING_HEIGHT.is_none()
            {
                let status = Command::new(new)
                    .args(["internal", "offer-rollback", "--token", &profile.token])
                    .args(["--network", &profile.network])
                    .status()
                    .map_err(message)?;
                // Older releases do not recognize the optional command (usage error).
                if !status.success() && status.code() != Some(2) {
                    return Err("chain recovery did not complete".into());
                }
            }
            swap_in()
        };
        let plan = update_run::plan(&self.known, &chosen);
        let timeout = self.update.sync_timeout;
        if current {
            prepare()?;
            // On the release installed, the start checks come first, as they refuse at once. Then
            // a relay or core left running whose own forger the plan stops is waited for before
            // that forger stops, so that no forger is stopped that cannot start again. Every other
            // wait keeps its place: a relay or core restarted itself stops its forger first, and
            // one behind its peers does not hold up the start of the other stopped roles.
            lifecycle::check_plan(&plan, &ops).map_err(message)?;
            let stops = |i: &Instance| {
                let forger = |s: &lifecycle::Step| matches!(s, lifecycle::Step::Stop(f) if f.role == Role::Forger && f.token == i.token && f.network == i.network);
                !chosen.iter().any(|k| k.instance == *i) && plan.iter().any(forger)
            };
            let early =
                |s: &lifecycle::Step| matches!(s, lifecycle::Step::WaitSynced(i) if stops(i));
            let (waits, plan): (Vec<_>, Vec<_>) = plan.iter().cloned().partition(early);
            for i in waits.iter().filter_map(|s| match s {
                lifecycle::Step::WaitSynced(i) => Some(i),
                _ => None,
            }) {
                let waited = lifecycle::wait_synced(i, &ops, timeout, false);
                say(waited
                    .map_err(|why| format!("{why}: nothing was stopped"))?
                    .line(&i.name()));
            }
            // A forger left stopped after all is named with the command that starts it.
            let start = |i: &Instance| {
                let unit = heartwood_cli::systemctl::unit_of(i).ok().flatten();
                update_run::forger_start_command(i, unit.as_ref(), ops.file(i))
            };
            return lifecycle::execute_checked(&plan, &ops, timeout, say)
                .map_err(|mut e| {
                    let left = |i: &&Instance| {
                        i.role == Role::Forger && e.left_stopped.contains(&i.name())
                    };
                    let starts = plan.iter().filter_map(|s| match s {
                        lifecycle::Step::Start(i) => Some(i),
                        _ => None,
                    });
                    e.forger_recovery = starts.filter(left).map(start).collect();
                    e.to_string()
                })
                .map(|()| names);
        }
        let ops = UpdateRun {
            ops,
            target: &self.target,
            profiles: &self.profiles,
            swap_in: &prepare,
            swap_back,
            mark: std::cell::Cell::new(Mark::now()),
        };
        update_run::execute(&plan, &ops, timeout, say).map_err(message)?;
        if !kept.is_empty() {
            say(format!(
                "still on the old binary: {} (a crash restart of its supervisor starts the new one)",
                kept.join(", ")
            ));
        }
        Ok(names)
    }

    /// Name each known role that does not run and that `taken` does not start, unless `notes` say
    /// so already, and how to start them: after a run that was broken off (a kill, a power cut),
    /// the next update says what is left stopped, also when it has nothing to install.
    fn name_stopped(&self, taken: &[Known], notes: &[String], say: &mut dyn FnMut(String)) {
        let stopped: Vec<&Instance> = (self.known.iter())
            .filter(|k| !k.running && !taken.contains(k))
            .map(|k| &k.instance)
            .collect();
        let line = |i: &&Instance| format!("{} is not running: update leaves it stopped", i.name());
        let lines: Vec<String> = stopped.iter().map(line).collect();
        let lines: Vec<String> = lines.into_iter().filter(|l| !notes.contains(l)).collect();
        if lines.is_empty() {
            return;
        }
        lines.into_iter().for_each(&mut *say);
        // One command per network, naming each token and the network, as the other start commands
        // printed here do: `start all` alone reads them from config.json, which may name neither.
        let mut networks: Vec<&str> = Vec::new();
        for i in &stopped {
            if !networks.contains(&i.network.as_str()) {
                networks.push(&i.network);
            }
        }
        for network in networks {
            let mut tokens: Vec<&str> = Vec::new();
            for i in stopped.iter().filter(|i| i.network == network) {
                if !tokens.contains(&i.token.as_str()) {
                    tokens.push(&i.token);
                }
            }
            let tokens: String = tokens.iter().map(|t| format!(" --token {t}")).collect();
            let all = format!("heartwood start all{tokens} --network {network}");
            say(format!(
                "start what is stopped with `{all}`, and a forger or a core with `{all} --forger` only if no other machine forges with its keys"
            ));
        }
    }

    /// The instances chosen by restart flags or individually at the terminal, and the notes of the
    /// plan of `--restart`. On the `current` release a role flag takes only a role that runs an
    /// earlier build, and says so of each one it leaves.
    fn choice(&self, current: bool) -> Result<(Vec<Known>, Vec<String>), String> {
        let u = &self.update;
        let flags = [
            (u.restart_relay, Role::Relay),
            (u.restart_forger, Role::Forger),
            (u.restart_core, Role::Core),
            (u.restart_indexer, Role::Indexer),
        ];
        let enabled = flags.into_iter().filter_map(|(on, r)| on.then_some(r));
        let roles: Vec<_> = enabled.collect();
        let ask = !self.yes() && stdin().is_terminal();
        if current && !u.restart && !roles.is_empty() {
            let older = update_run::runs_older;
            return Ok(update_run::chosen_older(&self.known, &roles, older));
        }
        if u.restart || !roles.is_empty() || u.no_restart || !ask {
            let all = u.restart;
            let restart = Restart { all, roles };
            return update_run::chosen_noted(&self.known, &restart).map_err(message);
        }
        let chosen = update_run::chosen_by(&self.known, |instance| {
            let question = format!("restart {} on the new binary?", instance.name());
            stdin().confirm(&question) == Some(true)
        });
        Ok((chosen, Vec::new()))
    }

    /// Refuse a release whose version the version floor in force on this network refuses; without
    /// the network's files to judge by, refuse unless `--yes`. The floor in force is the one at the
    /// relay's tip, the higher of what its API and its store read. Without a tip an install is
    /// judged by the last floor scheduled; a rollback (whose relay is usually stopped because the
    /// new release did not come up) is refused only by the floor in force from the first height,
    /// and a later floor that refuses it needs `--yes`, since whether it is in force is not known.
    fn floor(&self, version: &str) -> Result<(), String> {
        use heartwood_cli::doctor::seams::NodeView;
        use heartwood_cli::seams::NodeApi;
        let Some(relay) = self.profiles.first() else {
            return self.unless_yes("no relay instance to read the version floor from");
        };
        // The higher of the two: the API on the relay's port may be another process while the
        // relay is stopped, and a tip it reports below the store's would hide a floor in force.
        let api_tip = super::all::api_address(relay)
            .ok()
            .and_then(|api| super::all::loopback().last_block(api).ok())
            .map(|block| block.height);
        let tip = api_tip.max(store_tip(relay));
        let view = crate::doctor_view::CoreNodeView::from_process();
        let facts = |height| {
            #[cfg(feature = "test-program")]
            if let Some(facts) = test_floor(version, height) {
                return Ok(facts);
            }
            view.floor(relay, version, height)
        };
        let unknown_tip = tip.is_none() && self.update.rollback;
        let height = match (tip, unknown_tip) {
            (Some(height), _) => height,
            (None, true) => 1,
            (None, false) => u32::MAX,
        };
        match facts(height) {
            Ok(f) if f.refused_now => Err(format!(
                "the version floor in force on {} refuses version {version}: not installed",
                self.network
            )),
            Ok(f) if unknown_tip && !f.refused_from.is_empty() => {
                let from = f.refused_from.iter().map(u32::to_string);
                let from = from.collect::<Vec<_>>().join(", ");
                self.unless_yes(&format!(
                    "the relay's tip cannot be read, so it is not known whether the version floor on {} scheduled from height {from} is in force; it refuses version {version}",
                    self.network
                ))
            }
            Ok(_) => Ok(()),
            Err(e) => self.unless_yes(&format!("the version floor cannot be read ({e})")),
        }
    }

    /// Warn about, and refuse without `--yes`, a store whose schema is not the new binary's.
    fn schema(&self, new: Option<u32>) -> Result<(), String> {
        if SEALING_HEIGHT.is_some()
            && (new != Some(heartwood_database::sealing::PRIMARY_VERSION) || !self.yes())
        {
            return Err("a history upgrade requires --yes and a compatible primary schema".into());
        }
        let mut warnings = Vec::new();
        let path = |i: &Instance| Settings::in_data_dir(&i.paths.data).path;
        let stores: std::collections::BTreeSet<_> = self.profiles.iter().map(path).collect();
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

    fn unless_yes(&self, why: &str) -> Result<(), String> {
        if !self.yes() {
            return Err(format!("{why}: pass --yes to go on"));
        }
        super::tell(format!("warning: {why}"));
        Ok(())
    }
}

/// The index schema that a binary's `version --verbose` states (`index_schema: <n>`), and 6 for a
/// binary that states none: every release from before the statement reads index schema 6.
pub(crate) fn index_schema(text: &str) -> u32 {
    let facts = facts::parse(text).unwrap_or_default();
    facts
        .get("index_schema")
        .and_then(|s| s.parse().ok())
        .unwrap_or(6)
}

/// The index of `instance`'s data directory, judged for a binary (`binary`, as the line names it)
/// that reads index schema `reads`: `None` for no index, an index of that schema or of version 0
/// (see [`index_version`]); else the line that names it with the way out, and whether it was read
/// (`false`: it cannot be read). `known` tells whose `<data>/database` it is ([`way_out`]).
pub(crate) fn unread_index(
    known: &[Known],
    instance: &Instance,
    reads: u32,
    binary: &str,
) -> Option<(String, bool)> {
    let path = crate::app::indexer::index_path(&instance.paths.data);
    let name = path.display();
    let (line, read) = match index_version(&path) {
        Ok(None) => return None,
        Ok(Some(old)) if old == reads => return None,
        Ok(Some(old)) => (
            format!(
                "{name}: the index has schema {old} and {binary} reads index schema {reads}, and the indexer does not convert it"
            ),
            true,
        ),
        Err(e) => (format!("{name}: the index cannot be read ({e})"), false),
    };
    Some((format!("{line}: {}", way_out(known, instance, reads)), read))
}

/// The way out of an index of `instance`'s token that the binary reading index schema `reads`
/// does not read. Steps are given only for an indexer whose token is its own (no other role of the
/// token known): once that binary is installed (before, the old binary would start and write its
/// own schema again), stop it, delete `<data>/indexer` and `<data>/database`, and start it. For a
/// token shared with a relay or core, `<data>/database` is that relay's or core's store, and
/// deleting only `<data>/indexer` leaves an indexer that halts as `behind_store`: no half step is
/// given, the message points to section 19 of the operator guide.
fn way_out(known: &[Known], instance: &Instance, reads: u32) -> String {
    let data = &instance.paths.data;
    let (dir, store) = (data.join("indexer"), data.join("database"));
    let (dir, store) = (dir.display(), store.display());
    let token = known
        .iter()
        .filter(|k| k.instance.token == instance.token && k.instance.network == instance.network);
    let role = |role: Role| token.clone().find(|k| k.instance.role == role);
    let indexer = role(Role::Indexer).map(|k| k.instance.name());
    let alone = token.clone().all(|k| k.instance.role == Role::Indexer);
    match (indexer, alone) {
        (Some(ix), true) => format!(
            "{ix} is left as it is: once the binary that reads index schema {reads} is installed, \
             stop it, delete {dir} and {store} and nothing else in the data directory, and start it \
             again to rebuild its history from its relay (operating.md section 12)"
        ),
        (Some(ix), false) => {
            let chain = role(Role::Relay).or_else(|| role(Role::Core));
            let owner = chain.map_or("the relay or core of this token".into(), |k| {
                k.instance.name()
            });
            format!(
                "{ix} is left as it is: its token is shared with {owner}, whose store is {store}, \
                 so read operating.md section 19 before you delete anything"
            )
        }
        (None, _) => "no indexer of this token is known: if you run none, nothing is to be done; \
                      if you run one, read operating.md section 19 before you delete anything"
            .to_owned(),
    }
}

/// The line that names the index of the indexer `i` when the binary its start runs does not read
/// it, or it cannot be read: `program`, by default the program its restart runs (its unit's or its
/// supervisor's). `None` otherwise, and for a program that does not answer `version --verbose`:
/// its start says why it fails. An empty index is what a first start broken off while SQLite made
/// the file leaves: with no store beside it, a store with no block after the genesis block, or one
/// this binary cannot read (the start then says why), nothing was indexed yet and the start makes
/// the index, so it is `None`; beside a store with blocks it is named, as that indexer would halt.
pub(crate) fn unread_index_of(i: &Instance, program: Option<PathBuf>) -> Option<String> {
    let index = crate::app::indexer::index_path(&i.paths.data);
    let empty = fs::metadata(&index).is_ok_and(|m| m.is_file() && m.len() == 0);
    if empty && store_tip(i).is_none_or(|tip| tip <= heartwood_crypto::blocks::GENESIS_HEIGHT) {
        return None;
    }
    let recorded = || {
        update_run::restart_argv(i, None)
            .ok()?
            .first()
            .map(PathBuf::from)
    };
    let program = program.or_else(recorded)?;
    let text = output(&program, &["version", "--verbose"]).ok()?;
    let instances = lifecycle::instances(std::slice::from_ref(&i.token), Some(&i.network));
    let known = lifecycle::known_of(&instances.unwrap_or_default()).unwrap_or_default();
    let binary = program.display().to_string();
    unread_index(&known, i, index_schema(&text), &binary).map(|(line, _)| line)
}

/// Refuse the start of the indexer `i` before anything stops (`verb`: `restarted` for `heartwood
/// indexer restart`, `started` for `heartwood indexer start`), when the binary its start runs
/// ([`unread_index_of`]) does not read its index, or its index cannot be read: that binary would
/// refuse the index at its start.
pub(crate) fn refuse_unread_index(
    i: &Instance,
    program: Option<PathBuf>,
    verb: &str,
) -> Result<(), heartwood_cli::ProcessError> {
    match unread_index_of(i, program) {
        Some(line) => Err(heartwood_cli::ProcessError::Refused {
            name: i.name(),
            reason: format!("not {verb}: {line}"),
        }),
        None => Ok(()),
    }
}

/// The `user_version` of the index at `path`, read from the SQLite header (4 bytes, big-endian, at
/// offset 60) without SQLite: no lock is taken and no `-wal` or `-shm` file is opened or made, so an
/// indexer that holds the file, even under an exclusive lock, is neither waited for nor disturbed,
/// and nothing is created, recovered or checkpointed. The indexer checkpoints its log as it runs
/// and as it closes, so the header holds its version. `None` without a file and for version 0 (a
/// new index, or one whose version is still only in the log); an error for any other file, an
/// empty one included.
fn index_version(path: &Path) -> std::io::Result<Option<u32>> {
    use std::io::{Error, ErrorKind, Read};
    let not = |what: &str| Error::new(ErrorKind::InvalidData, format!("the file is {what}"));
    match fs::metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_file() => return Err(not("not a regular file")),
        Ok(_) => {}
    }
    let mut header = Vec::with_capacity(100);
    fs::File::open(path)?.take(100).read_to_end(&mut header)?;
    match header.get(60..64) {
        _ if header.is_empty() => Err(not("empty")),
        Some(&[a, b, c, d]) if header.len() == 100 && header.starts_with(b"SQLite format 3\0") => {
            Ok(Some(u32::from_be_bytes([a, b, c, d])).filter(|v| *v != 0))
        }
        _ => Err(not("not an SQLite database")),
    }
}

/// The tip of the store of `relay` (or of an indexer, which keeps one in its data directory too),
/// opened read-only; `None` when there is no store, no block or the store cannot be read by this
/// binary.
fn store_tip(relay: &Instance) -> Option<u32> {
    use heartwood_database::ChainRead;
    let settings = Settings::in_data_dir(&relay.paths.data);
    if !settings.path.is_file() {
        return None;
    }
    Reader::open(&settings).ok()?.tip_height().ok()?
}

/// Test seam: the floor of a network whose files a test cannot have. `HEARTWOOD_TEST_FLOOR_REFUSES`
/// names the version the floor refuses from the first height (any other name: it refuses none);
/// `HEARTWOOD_TEST_FLOOR_FROM` is `<version>@<height>`, a floor scheduled from that height.
#[cfg(feature = "test-program")]
fn test_floor(version: &str, height: u32) -> Option<heartwood_cli::doctor::seams::FloorFacts> {
    use heartwood_cli::doctor::seams::FloorFacts;
    if let Ok(refused) = std::env::var("HEARTWOOD_TEST_FLOOR_REFUSES") {
        let refused_now = refused == version;
        let refused_from = Vec::new();
        return Some(FloorFacts {
            refused_now,
            refused_from,
        });
    }
    let scheduled = std::env::var("HEARTWOOD_TEST_FLOOR_FROM").ok()?;
    let (refused, from) = scheduled.split_once('@')?;
    let from: u32 = from.parse().ok()?;
    let refuses = refused == version;
    Some(FloorFacts {
        refused_now: refuses && height >= from,
        refused_from: [from]
            .into_iter()
            .filter(|_| refuses && height < from)
            .collect(),
    })
}

/// Embedded networks can always use their release data, including after binary rollback.
/// Preserve the join bundle copies in a fresh directory beside the originals.
fn retire_copies(profile: &Instance) -> Result<(), String> {
    if heartwood_kernel::config::embedded::embedded(&profile.network).is_none() {
        return Ok(());
    }
    let dir = profile.paths.config.join("crypto");
    let backup = dir.join(format!("join-{}-{}", now(), std::process::id()));
    let mut files = Vec::new();
    for name in ["network.json", "milestones.json"] {
        let path = dir.join(name);
        let invalid = || format!("{}: expected a regular join bundle file", path.display());
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() && !dir.is_symlink() => files.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(invalid()),
        }
    }
    if !files.is_empty() {
        let dest = backup.display();
        let error = |e| format!("cannot move join bundle copies to {dest}: {e}");
        fs::create_dir(&backup).map_err(error)?;
        super::tell(format!("keeping join bundle copies in {dest}"));
        for name in files {
            fs::rename(dir.join(name), backup.join(name)).map_err(error)?;
        }
    }
    Ok(())
}

/// The step `decided` for a request without `--to` (`plain`) or with it: a plain update on a channel
/// whose newest release is older than the installed one has nothing to do, and says so as `--check`
/// does (exit 0); only `--to TAG --yes` downgrades. The line to say instead of "up to date", if any.
fn plain_step(
    decided: Result<Step, UpdateError>,
    plain: bool,
) -> Result<(Step, Option<String>), String> {
    match decided {
        Err(UpdateError::Downgrade { installed, tag }) if plain => {
            let newest = ReleaseTag::parse(&tag).map_err(message)?;
            let stamp = ReleaseTag::parse(&installed).map_err(message)?;
            let line = check_line(&installed, &newest).1;
            Ok((Step::UpToDate(stamp), Some(line)))
        }
        decided => decided.map(|step| (step, None)).map_err(message),
    }
}

/// Whether `path` is a directory of the user `uid` that no one else can write to.
fn private_dir(path: &Path, uid: u32) -> bool {
    let meta = path.symlink_metadata();
    meta.is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)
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
    #[cfg(feature = "test-program")]
    if let Ok(tag) = std::env::var("HEARTWOOD_TEST_INSTALLED_TAG")
        && let Ok(tag) = ReleaseTag::parse(&tag)
    {
        return Installed::Stamped(tag);
    }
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
        return TrustedKeys::from_spki(&[("test", &der)]).map_err(message);
    }
    let _ = update;
    TrustedKeys::pinned().map_err(message)
}

/// The standard output of `program args`, which must exit 0 (its standard error otherwise).
fn output(program: &Path, args: &[impl AsRef<std::ffi::OsStr>]) -> Result<String, String> {
    let result = Command::new(program).args(args).output();
    let out = result.map_err(|e| format!("{}: {e}", program.display()))?;
    match out.status.success() {
        true => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        false => Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
    }
}

/// The operations of the restart: this binary's role operations, the replacement, and the check
/// of a started process's file.
struct UpdateRun<'a> {
    ops: Ops,
    profiles: &'a [Instance],
    target: &'a Path,
    swap_in: &'a dyn Fn() -> Result<(), String>,
    swap_back: &'a dyn Fn() -> Result<(), String>,
    /// When the binary was last replaced.
    mark: std::cell::Cell<Mark>,
}

impl UpdateOps for UpdateRun<'_> {
    fn roles(&self) -> &dyn Lifecycle {
        &self.ops
    }

    fn forger_start_command(&self, instance: &Instance) -> String {
        let unit = heartwood_cli::systemctl::unit_of(instance).ok().flatten();
        update_run::forger_start_command(instance, unit.as_ref(), self.ops.file(instance))
    }

    fn binary_rollback_safe(&self) -> bool {
        SEALING_HEIGHT.is_none()
    }

    fn swap(&self) -> Result<(), String> {
        let _locks = crate::app::store_upgrade::stopped(self.profiles)?;
        (self.swap_in)()?;
        self.mark.set(Mark::now());
        Ok(())
    }

    fn swap_back(&self) -> Result<(), String> {
        (self.swap_back)()?;
        self.mark.set(Mark::now());
        Ok(())
    }

    /// The started role's file, checked for up to ten seconds (its pid may not be written yet):
    /// from its start time and its program, never from the node's own `/proc/<pid>/exe`
    /// ([`update_run::runs_new_file`]).
    fn runs_target(&self, instance: &Instance, pid: Option<u32>) -> Result<(), String> {
        let mark = self.mark.get();
        let mut last = Err("its process id is not known".to_owned());
        for _ in 0..100 {
            let pid = pid.or_else(|| heartwood_cli::process::status(instance).ok()?.pid);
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

    /// The way out of an unread index names steps only for an indexer whose token is its own; a
    /// token shared with a relay or core gets no half step (deleting only `<data>/indexer` leaves an
    /// indexer halted as `behind_store`) and is sent to section 19 of the guide.
    #[test]
    fn the_way_out_gives_steps_only_to_an_indexer_whose_token_is_its_own() {
        let root = Path::new("/nodes/heartwood");
        let of = |role: Role| Known {
            instance: Instance {
                token: "heartwood".into(),
                network: "testnet".into(),
                role,
                paths: heartwood_kernel::paths::Paths {
                    config: root.join("config"),
                    data: root.join("data"),
                    cache: root.join("cache"),
                    log: root.join("log"),
                    temp: root.join("temp"),
                },
            },
            running: true,
            started_at_ms: None,
            standing: true,
            holds: Vec::new(),
        };
        let (indexer, relay) = (of(Role::Indexer), of(Role::Relay));
        let shared = way_out(&[indexer.clone(), relay.clone()], &indexer.instance, 8);
        assert_eq!(
            shared,
            "heartwood-testnet-indexer is left as it is: its token is shared with \
             heartwood-testnet-relay, whose store is /nodes/heartwood/data/database, so read \
             operating.md section 19 before you delete anything"
        );
        let alone = way_out(std::slice::from_ref(&indexer), &indexer.instance, 8);
        assert!(
            alone.contains(
                "stop it, delete /nodes/heartwood/data/indexer and /nodes/heartwood/data/database"
            ),
            "{alone}"
        );
        let none = way_out(std::slice::from_ref(&relay), &relay.instance, 8);
        assert_eq!(
            none,
            "no indexer of this token is known: if you run none, nothing is to be done; if you run \
             one, read operating.md section 19 before you delete anything"
        );
    }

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

    /// A plain update on a channel behind the installed release has nothing to do and says so as
    /// `--check` does; with `--to` the downgrade refusal stands.
    #[test]
    fn a_plain_update_on_a_channel_behind_the_installed_release_is_nothing_to_update() {
        let behind = || {
            Err(UpdateError::Downgrade {
                installed: "v0.1.0-testnet.3".into(),
                tag: "v0.1.0-testnet.2".into(),
            })
        };
        let (step, line) = plain_step(behind(), true).unwrap();
        let stamp = ReleaseTag::parse("v0.1.0-testnet.3").unwrap();
        assert!(matches!(step, Step::UpToDate(tag) if tag == stamp));
        let line = line.unwrap();
        assert!(
            line.starts_with("the channel is behind this binary"),
            "{line}"
        );
        let refused = plain_step(behind(), false).unwrap_err();
        assert!(refused.contains("--yes to downgrade"), "{refused}");
        let stale = plain_step(Err(UpdateError::Unstamped("v0.1.0-testnet.2".into())), true);
        assert!(stale.is_err());
    }

    #[test]
    fn check_reports_an_update_when_the_testnet_counter_restarts() {
        let newest = ReleaseTag::parse("v0.2.0-testnet.1").unwrap();
        assert_eq!(
            check_line("v0.1.0-testnet.7", &newest),
            (
                true,
                "update available: v0.1.0-testnet.7 -> v0.2.0-testnet.1".to_owned()
            )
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
                let argv = update_run::restart_argv(&instance, ops.file(&instance)).unwrap();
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
    fn a_network_without_embedded_files_keeps_its_own_configuration() {
        use heartwood_cli::instance::{InstanceFlags, resolve};

        let dir = std::env::temp_dir().join(format!("hw-update-network-{}", std::process::id()));
        let flags = InstanceFlags {
            token: Some("update-network".into()),
            network: Some("devnet".into()),
        };
        let profile = resolve(Role::Relay, &flags, &|_| None, &dir, &dir).unwrap();
        let crypto = profile.paths.config.join("crypto");
        fs::create_dir_all(&crypto).unwrap();
        for file in ["milestones.json", "network.json"] {
            fs::write(crypto.join(file), file).unwrap();
        }
        retire_copies(&profile).unwrap();
        for file in ["milestones.json", "network.json"] {
            assert_eq!(fs::read_to_string(crypto.join(file)).unwrap(), file);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_store_tip_is_none_without_a_store_or_a_block_and_nothing_is_created() {
        use heartwood_cli::instance::{InstanceFlags, resolve};

        let dir = std::env::temp_dir().join(format!("hw-update-tip-{}", std::process::id()));
        let flags = InstanceFlags {
            token: Some("update-tip".into()),
            network: Some("devnet".into()),
        };
        let relay = resolve(Role::Relay, &flags, &|_| None, &dir, &dir).unwrap();
        let settings = Settings::in_data_dir(&relay.paths.data);
        assert_eq!(store_tip(&relay), None);
        assert!(!settings.path.exists());
        fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
        drop(heartwood_database::Database::open(&settings).unwrap());
        assert_eq!(store_tip(&relay), None);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_index_version_is_read_from_the_header_and_nothing_is_created_beside_it() {
        let dir = std::env::temp_dir().join(format!("hw-update-index-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("index.sqlite");
        assert_eq!(index_version(&path).unwrap(), None);
        assert!(!path.exists());
        fs::write(&path, b"").unwrap();
        assert!(index_version(&path).is_err());
        fs::write(&path, [0_u8; 100]).unwrap();
        assert!(index_version(&path).is_err());
        fs::remove_file(&path).unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (x);")
            .unwrap();
        drop(db);
        // Version 0: a new index, or one whose version is still only in the log.
        assert_eq!(index_version(&path).unwrap(), None);
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", 6).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        assert_eq!(index_version(&path).unwrap(), Some(6));
        drop(db);
        let beside: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(beside, ["index.sqlite"]);
        assert!(index_version(&dir).is_err());
        assert_eq!(index_schema("0.2.0\nstore_schema: 4\nindex_schema: 8\n"), 8);
        // A binary that states none reads index schema 6, as every release before the statement.
        assert_eq!(index_schema("0.1.0\nstore_schema: 4\n"), 6);
        fs::remove_dir_all(&dir).unwrap();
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
