//! A configured executable is confined to its compiled development profiles.
//! Inspect configuration and metadata first. Bind the role's disposable key files
//! only after isolation and hardening. Normal role and signing checks still apply.

use super::{Command, clear, core, forger, indexer, relay, snapshot};
use heartwood_cli::{Instance, Role, instance::check_name};
use heartwood_crypto::managers::config::SEALING_HEIGHT;
use heartwood_kernel::paths::Paths;
use heartwood_primitives::{hash::sha256, hex};
use serde_json::Value;
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

// No runtime input can select a network or supply its pins.
const PROFILE_PINS: Option<&str> = None;

pub(crate) mod refresh;
mod register;
const BODY: usize = 1 + 8 + 8 + 32 + 4 + 32 + 3 * 32 + 36 + 32 + 36 + 4 + 32;
const RECEIPT: usize = BODY + 2 * heartwood_primitives::mldsa::SIGNATURE_LEN;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const DIRS: [&str; 5] = ["config", "data", "cache", "log", "temp"];
const FILES: [&str; 9] = [
    "genesis-manifest.json",
    "crypto/network.json",
    "crypto/genesisBlock.json",
    "crypto/milestones.json",
    "crypto/exceptions.json",
    "config.json",
    ".env",
    "app.json",
    "peers.json",
];

fn selection(command: &Command) -> Result<(&str, Role)> {
    use Command::*;
    let (token, network, role) = match command {
        Relay(relay::RelayCommand::Run(r)) if r.passphrase_file.is_none() && r.env.is_none() => {
            (&r.token, &r.network, Role::Relay)
        }
        Core(core::CoreCommand::Run(c))
            if c.relay.passphrase_file.is_none() && c.relay.env.is_none() =>
        {
            (&c.relay.token, &c.relay.network, Role::Core)
        }
        Indexer(indexer::IndexerCommand::Run(r))
            if r.passphrase_file.is_none() && r.env.is_none() =>
        {
            (&r.token, &r.network, Role::Indexer)
        }
        Forger(forger::ForgerCommand::Run(r)) if r.passphrase_file.is_none() && r.env.is_none() => {
            (&r.token, &r.network, Role::Forger)
        }
        Forger(forger::ForgerCommand::ConfirmRecord(r))
            if r.passphrase_file.is_none() && r.env.is_none() =>
        {
            (&r.token, &r.network, Role::Forger)
        }
        Snapshot(snapshot::SnapshotCommand::Rollback(r)) => {
            (&r.instance.token, &r.instance.network, Role::Relay)
        }
        State(clear::StateCommand::Clear(r)) | Pool(clear::PoolCommand::Clear(r)) => {
            (&r.instance.token, &r.instance.network, Role::Relay)
        }
        _ => return Err("command disabled in a sealed development build".into()),
    };
    if network.as_deref() != Some("devnet") {
        return Err("explicit --network devnet required".into());
    }
    Ok((token.as_deref().ok_or("explicit --token required")?, role))
}

fn private(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || path.canonicalize()?.as_os_str() != path {
        return Err("expected an absolute private directory without links".into());
    }
    Ok(())
}

// Check mutable directories without reading any store, log or signing record.
fn regular(path: &Path, depth: usize, remaining: &mut usize) -> Result<()> {
    let meta = path.symlink_metadata()?;
    *remaining = remaining.checked_sub(1).ok_or("profile too large")?;
    if meta.is_dir() && depth > 0 {
        for item in path.read_dir()? {
            regular(&item?.path(), depth - 1, remaining)?;
        }
    } else if !meta.is_file() || meta.nlink() != 1 {
        return Err("unexpected profile entry or link".into());
    }
    Ok(())
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing profile field {key}").into())
}

fn profile(pins: &Value, height: u32, token: &str, role: Role) -> Result<Instance> {
    check_name("token", token)?;
    let selected = pins
        .get("profiles")
        .and_then(|p| p.get(token))
        .ok_or("unlisted profile")?;
    if height == 0
        || pins.get("height").and_then(Value::as_u64) != Some(u64::from(height))
        || !selected.is_object()
    {
        return Err("unknown sealing height or profile".into());
    }
    let root = Path::new(field(pins, "root")?);
    private(root)?;
    let dir = root.join(token);
    private(&dir)?;
    let [config, data, cache, log, temp] = DIRS.map(|name| dir.join(name));
    let mut remaining = 65536;
    for path in [&config, &data, &cache, &log, &temp] {
        private(path)?;
        regular(path, 8, &mut remaining)?;
    }
    if config.join("crypto/checkpoint.json").try_exists()? {
        return Err("unlisted checkpoint".into());
    }
    let deny = config.join("deny").try_exists()?;
    if deny != selected.get("deny").is_some() {
        return Err("unexpected or missing deny file".into());
    }
    for name in FILES.into_iter().chain(deny.then_some("deny")) {
        let path = config.join(name);
        let expected = if name.starts_with("crypto/") || name == "genesis-manifest.json" {
            pins.get("files").ok_or("missing chain pins")?
        } else {
            selected
        };
        let mut bytes = Vec::new();
        const LIMIT: u64 = 8 << 20;
        fs::File::open(path)?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT || field(expected, name)? != hex::encode(&sha256(&bytes)) {
            return Err(format!("unapproved profile file {name}").into());
        }
        if name == "config.json" {
            let names: Value = serde_json::from_slice(&bytes)?;
            if field(&names, "network")? != "devnet" || field(&names, "token")? != token {
                return Err("profile names differ".into());
            }
        }
    }
    let files = crate::config::load_node_crypto("devnet", &config)?;
    let (genesis, _) = crate::app::network::pinned_genesis(&files)?;
    if files.network.name != "devnet"
        || files.network.chain_id != 27_668
        || field(pins, "epoch")? != files.network.epoch
        || field(pins, "genesis")? != hex::encode(&genesis.genesis_hash)
        || field(pins, "ceremony")? != hex::encode(&genesis.ceremony_id)
        || !files.milestones.enforces_finality_rules_at(2)
        || !files
            .milestones
            .entries()
            .iter()
            .any(|e| e.height == height)
    {
        return Err("wrong development chain or sealing milestone".into());
    }
    Ok(Instance {
        token: token.into(),
        network: "devnet".into(),
        role,
        paths: Paths {
            config,
            data,
            cache,
            log,
            temp,
        },
    })
}

fn build() -> Result<Value> {
    if crate::RELEASE.is_some()
        || !cfg!(feature = "devnet")
        || cfg!(any(
            feature = "difftest",
            feature = "malicious",
            feature = "test-program"
        ))
    {
        return Err("sealed development build required".into());
    }
    Ok(serde_json::from_str(
        PROFILE_PINS.ok_or("missing compiled profile pins")?,
    )?)
}

fn paths(
    pins: &Value,
    token: &str,
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Result<()> {
    check_name("token", token)?;
    let root = Path::new(field(pins, "root")?).join(token);
    let mut expected = DIRS
        .map(|d| (format!("HEARTWOOD_PATH_{}", d.to_uppercase()), root.join(d)))
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    for (key, value) in vars {
        let key = key.to_string_lossy();
        if key.starts_with("HEARTWOOD_")
            && expected
                .remove(key.as_ref())
                .is_none_or(|p| p.as_os_str() != value)
        {
            return Err("unexpected environment override or profile path".into());
        }
    }
    if !expected.is_empty() {
        return Err("all five private paths are required".into());
    }
    Ok(())
}

fn keys(config: &Path, selected: &Value, role: Role) -> Result<()> {
    let signer = selected.get("validators.json").is_some();
    if signer != config.join("validators.json").try_exists()?
        || (!signer && matches!(role, Role::Forger | Role::Core))
    {
        return Err("wrong validator profile".into());
    }
    for name in ["node-key.json"]
        .into_iter()
        .chain(signer.then_some("validators.json"))
    {
        let expected = field(selected, name)?;
        let file = fs::File::open(config.join(name))?;
        let meta = file.metadata()?;
        const MAX: u64 = 1 << 20;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() > MAX {
            return Err("invalid private key file".into());
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(MAX as usize + 1));
        file.take(MAX + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX || hex::encode(&sha256(&bytes)) != expected {
            return Err("key file differs from pinned profile".into());
        }
    }
    Ok(())
}

pub(super) fn check(command: &Command) -> Result<()> {
    let Some(height) = SEALING_HEIGHT else {
        return Ok(());
    };
    let pins = build()?;
    if matches!(command, Command::Version { .. }) {
        return Ok(());
    }
    let (token, role) = selection(command)?;
    paths(&pins, token, std::env::vars_os())?;
    isolate(&pins)?;
    let instance = profile(&pins, height, token, role)?;
    let selected = pins
        .get("profiles")
        .and_then(|p| p.get(token))
        .ok_or("unlisted profile")?;
    keys(&instance.paths.config, selected, role)
}

fn isolate(pins: &Value) -> Result<()> {
    // The validator host locks deliberately ignore the five profile overrides.
    let home = Path::new(field(pins, "root")?).join("home");
    if std::env::home_dir().as_ref() != Some(&home) {
        return Err("expected the private development home".into());
    }
    private(&home)?;
    regular(&home, 8, &mut 65536)?;
    // Only the isolated, single-host topology is supported.
    let interfaces = fs::read_to_string("/proc/self/net/dev")?;
    if !interfaces
        .lines()
        .skip(2)
        .map(|line| line.split(':').next().unwrap_or_default().trim())
        .eq(["lo"])
    {
        return Err("a loopback-only network namespace is required".into());
    }
    if !heartwood_cli::key::harden_process() {
        return Err("development process hardening failed".into());
    }
    Ok(())
}

/// Recognize the stopped operation only in an activated development build.
/// Leave the ordinary command tree, error suggestions and help unchanged.
pub fn history_upgrade(args: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
    let height = SEALING_HEIGHT?;
    let command = args.get(1)?.as_os_str();
    if command == "history-import" {
        return Some(crate::exit(import(height, args.get(2..)?)));
    }
    if command == "history-refresh" || command == "history-propose" {
        return Some(crate::exit(refresh::run(
            height,
            command == "history-propose",
            args.get(2..)?,
        )));
    }
    if command != "history-upgrade" {
        return None;
    }
    Some(crate::exit(upgrade(height, args.get(2..)?)))
}

fn import(activation: u32, args: &[std::ffi::OsString]) -> Result<()> {
    let [yes, name, peer, height, id, finalized, anchor] = args else {
        return Err(
            "expected history-import --yes TOKEN PEER_INDEX TIP TIP_ID FINALIZED FINALIZED_ID"
                .into(),
        );
    };
    if yes != "--yes" {
        return Err("history-import requires --yes".into());
    }
    let token = name.to_str().ok_or("invalid profile")?;
    let (_, profile) = stopped_profile(activation, token)?;
    let number = |n: &std::ffi::OsString| -> Result<u32> {
        Ok(n.to_str().ok_or("invalid number")?.parse()?)
    };
    let digest = |id: &std::ffi::OsString| -> Result<[u8; 32]> {
        Ok(hex::decode_array(id.to_str().ok_or("invalid id")?)?)
    };
    let end = crate::app::import::Endpoint {
        tip: (number(height)?, digest(id)?),
        finalized: (number(finalized)?, digest(anchor)?),
    };
    crate::selftest::at_start("history import")?;
    crate::app::import::stopped(&profile, activation, usize::try_from(number(peer)?)?, end)
}

fn stopped_profile(activation: u32, token: &str) -> Result<(Value, Instance)> {
    let pins = build()?;
    if std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("HEARTWOOD_")) {
        return Err("no profile overrides during a stopped operation".into());
    }
    isolate(&pins)?;
    let instance = profile(&pins, activation, token, Role::Relay)?;
    let selected = pins
        .get("profiles")
        .and_then(|p| p.get(token))
        .ok_or("unlisted profile")?;
    keys(&instance.paths.config, selected, Role::Relay)?;
    Ok((pins, instance))
}

fn upgrade(height: u32, args: &[std::ffi::OsString]) -> Result<()> {
    let pins = build()?;
    let mut names = args.iter();
    if names.next().is_none_or(|yes| yes != "--yes") || names.len() == 0 {
        return Err("expected history-upgrade --yes TOKEN [TOKEN ...]".into());
    }
    if std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("HEARTWOOD_")) {
        return Err("no profile overrides during a stopped upgrade".into());
    }
    isolate(&pins)?;
    let mut profiles = Vec::new();
    for name in names {
        let token = name.to_str().ok_or("invalid token")?;
        let instance = profile(&pins, height, token, Role::Relay)?;
        keys(
            &instance.paths.config,
            pins.get("profiles")
                .and_then(|p| p.get(token))
                .ok_or("unlisted profile")?,
            Role::Relay,
        )?;
        profiles.push(instance);
    }
    crate::selftest::at_start("history upgrade")?;
    let _locks = crate::app::store_upgrade::stopped(&profiles)?;
    let images = profiles.iter().map(stage).collect::<Result<Vec<_>>>()?;
    for image in images {
        image.install()?;
    }
    Ok(())
}

struct Image {
    temp: std::path::PathBuf,
    directory: fs::File,
}

impl Image {
    fn install(self) -> Result<()> {
        fs::rename(&self.temp, self.temp.with_file_name("heartwood"))?;
        self.directory.sync_all()?;
        Ok(())
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp);
    }
}

// Copy this running image, never a replacement supplied by a path argument.
fn stage(instance: &Instance) -> Result<Image> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = instance.paths.data.parent().ok_or("missing profile")?;
    let directory = fs::File::open(dir)?;
    let mut source = fs::File::open("/proc/self/exe")?;
    let len = source.metadata()?.len();
    // A crash may leave a partial image. Never reopen or overwrite it.
    for slot in 0..1000 {
        let temp = dir.join(format!(".heartwood-{slot}"));
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            opened => opened?,
        };
        let image = Image { temp, directory };
        if std::io::copy(&mut source, &mut file)? != len {
            return Err("short copy of history executable".into());
        }
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
        file.sync_all()?;
        return Ok(image);
    }
    Err("no free slot for history executable".into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::testing::Scratch;
    use heartwood_cli::seams::{GenerateOptions, Profile};
    use serde_json::json;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn no_network_can_select_history_in_configuration() {
        use heartwood_crypto::{Hrp, Milestones, Network};
        assert_eq!(SEALING_HEIGHT, None);
        assert!(PROFILE_PINS.is_none());
        for (name, hrp) in [("mainnet", Hrp::Ice), ("testnet", Hrp::Tice)] {
            let mut config = json!({"name":name,"chainId":1,"hrp":if name=="testnet" {"tice"} else {"ice"},"epoch":"2026-01-01T00:00:00Z"});
            Network::load(&config.to_string()).unwrap();
            for key in [
                "sealingHeight",
                "sealing_height",
                "history.sealingHeight",
                "sealing.height",
            ] {
                config[key] = json!(1);
                assert!(Network::load(&config.to_string()).is_err());
                config.as_object_mut().unwrap().remove(key);
                let entries = json!({"milestones":[{"height":1,key:1}]});
                assert!(Milestones::load(&entries.to_string(), hrp).is_err());
            }
        }
    }

    #[test]
    fn instance_and_component_options_cannot_request_a_height() {
        use heartwood_kernel::config::app;
        let root = Scratch::new("history-options");
        let files = [root.path().join("config.json")];
        let entry = json!({"plugins":[]});
        for name in ["testnet", "mainnet"] {
            for options in [
                json!({"sealingHeight":1}),
                json!({"sealing":{"height":1}}),
                json!({"history":{"sealing_height":1}}),
                json!({"unrelated":1}),
            ] {
                let other = options.get("unrelated").is_some();
                let mut instance = options.clone();
                instance["network"] = json!(name);
                fs::write(&files[0], instance.to_string()).unwrap();
                assert_eq!(heartwood_cli::instance::read_config(&files).is_ok(), other);
                let text = json!({"relay":{"plugins":[{"package":"heartwood-blockchain","options":options}]},"core":entry,"forger":entry});
                assert_eq!(
                    app::parse(&text.to_string(), app::Role::Relay).is_ok(),
                    other
                );
            }
        }
    }

    fn command(line: &str) -> Command {
        crate::commands::parse(line.split_whitespace().map(Into::into).collect()).unwrap()
    }

    #[test]
    fn only_explicit_foreground_roles_and_recovery_may_proceed() {
        for line in [
            "relay run",
            "indexer run",
            "core run",
            "forger run",
            "forger confirm-record --validator example",
            "snapshot rollback --height 15",
            "pool clear",
            "state clear",
        ] {
            let run = |network: &str| {
                command(&format!(
                    "heartwood {line} --network {network} --token node1"
                ))
            };
            assert_eq!(selection(&run("devnet")).unwrap().0, "node1");
            for wrong in ["testnet", "mainnet", "devnet-copy"] {
                assert!(selection(&run(wrong)).is_err());
                assert!(
                    check(&run(wrong)).is_ok(),
                    "unconfigured dispatch is unchanged"
                );
            }
        }
        for line in [
            "relay start",
            "relay run --network devnet",
            "forger run --token node1",
            "forger run --network devnet --token node1 --passphrase-file elsewhere",
            "indexer run --network devnet --token node1 --env other",
            "service install --network devnet --role relay",
        ] {
            assert!(selection(&command(&format!("heartwood {line}"))).is_err());
        }
    }

    #[test]
    fn every_directory_must_match_and_overrides_are_refused() {
        let pins = json!({"root":"/private"});
        let mut vars: Vec<_> = DIRS
            .map(|name| {
                (
                    format!("HEARTWOOD_PATH_{}", name.to_uppercase()).into(),
                    format!("/private/node1/{name}").into(),
                )
            })
            .into();
        assert!(paths(&pins, "node1", vars.clone().into_iter()).is_ok());
        for i in 0..vars.len() {
            let mut wrong = vars.clone();
            wrong[i].1 = "/elsewhere".into();
            assert!(paths(&pins, "node1", wrong.into_iter()).is_err());
        }
        vars.push(("HEARTWOOD_P2P_HOST".into(), "other".into()));
        assert!(paths(&pins, "node1", vars.into_iter()).is_err());
        assert!(paths(&pins, "node1", std::iter::empty()).is_err());
    }

    #[test]
    fn disposable_key_files_are_bound_to_their_token() {
        let dir = Scratch::new("key-pins");
        let node = dir.path().join("node-key.json");
        let validators = dir.path().join("validators.json");
        for file in [&node, &validators] {
            fs::write(file, b"inert").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let pin = hex::encode(&sha256(b"inert"));
        let mut selected = json!({"node-key.json":pin, "validators.json":pin});
        let check = |role| keys(dir.path(), &selected, role);
        check(Role::Forger).unwrap();
        fs::write(&validators, b"different").unwrap();
        assert!(check(Role::Forger).is_err());
        fs::remove_file(validators).unwrap();
        assert!(check(Role::Forger).is_err());
        selected.as_object_mut().unwrap().remove("validators.json");
        keys(dir.path(), &selected, Role::Indexer).unwrap();
        assert!(keys(dir.path(), &selected, Role::Forger).is_err());
        fs::write(&node, b"different").unwrap();
        assert!(keys(dir.path(), &selected, Role::Indexer).is_err());
    }

    fn legacy(pins: &Value) -> Instance {
        use crate::app::network::{NetworkRules, pinned_genesis};
        use heartwood_blockchain::{ChainStore, restore};
        let node = profile(pins, 1, "node1", Role::Relay).unwrap();
        let files = crate::config::load_node_crypto("devnet", &node.paths.config).unwrap();
        let (pin, genesis) = pinned_genesis(&files).unwrap();
        let rules = NetworkRules::new(&files, &pin);
        let settings = heartwood_database::Settings::in_data_dir(&node.paths.data);
        let mut store = ChainStore::open(&settings).unwrap();
        use heartwood_blockchain::CommitObserver;
        use heartwood_indexer::{ChainPin, Health, IndexerObserver, Ingest, follower};
        let restored = restore::restore(&mut store, &rules, &pin, &genesis).unwrap();
        let identity = ChainPin {
            chain_id: files.network.chain_id,
            genesis_hash: pin.genesis_hash,
            ceremony_id: pin.ceremony_id,
        };
        let index = follower::open(
            &crate::app::indexer::index_path(&node.paths.data),
            &identity,
        )
        .unwrap();
        let health = Health::new();
        let mut observer = IndexerObserver::new(
            index.clone(),
            Ingest::new(std::sync::Arc::new(files.milestones)),
            genesis,
            health.clone(),
        );
        observer.restarted(&restored.state);
        assert_eq!(health.failure(), None);
        assert_eq!(index.lock().unwrap().tip().unwrap().unwrap().height, 1);
        node
    }

    #[test]
    fn a_matching_tip_does_not_hide_a_damaged_index_body() {
        use crate::app::{indexer::index_path, store_upgrade::stopped_at};
        use heartwood_database::{Reader, Settings};
        let (_root, pins) = fixture("damaged-index");
        let node = legacy(&pins);
        let path = index_path(&node.paths.data);
        let db = rusqlite::Connection::open(&path).unwrap();
        assert!(
            db.execute("UPDATE transactions SET bytes=zeroblob(length(bytes))", [])
                .unwrap()
                > 0
        );
        drop(db);
        let primary = Settings::in_data_dir(&node.paths.data);
        let refused = stopped_at(&[node], 1).unwrap_err();
        assert!(
            refused.contains("index") || refused.contains("transaction"),
            "{refused}"
        );
        assert_eq!(Reader::store_version(&primary).unwrap(), 4);
        assert_eq!(
            Reader::store_version(&Settings { path }).unwrap(),
            i64::from(heartwood_database::sealing::INDEX_VERSION)
        );
    }

    #[test]
    fn stopped_selection_checks_the_last_profile_before_backing_up_the_first() {
        use crate::app::store_upgrade::{stopped, stopped_at};
        use heartwood_blockchain::finality_anchor as anchor;
        use heartwood_cli::supervisor::{self, signals};
        use heartwood_database::{Reader, Settings, sealing::require_ready};
        let (_first, pins) = fixture("first-stopped");
        let (_second, other) = fixture("second-stopped");
        let one = legacy(&pins);
        let two = legacy(&other);
        let data = &one.paths.data;
        let backup = data.join("before-history-0");
        let profiles = [one.clone(), two.clone()];
        let try_all = || stopped_at(&profiles, 1);
        assert!(stopped(&profiles).unwrap().is_empty());
        assert!(history_upgrade(&["heartwood".into(), "history-upgrade".into()]).is_none());
        assert!(require_ready(data, 1).is_err());
        assert!(stopped_at(&[one.clone(), one.clone()], 1).is_err());
        supervisor::RunDir::open(&two).unwrap();
        for role in [Role::Relay, Role::Indexer, Role::Forger, Role::Core] {
            let node = Instance {
                role,
                ..two.clone()
            };
            for lock in [node.lock_path(), node.supervisor_lock_path()] {
                let held = signals::take_lock(&lock).unwrap().unwrap();
                assert!(try_all().unwrap_err().contains("stop "));
                drop(held);
            }
        }
        for marker in anchor::markers_in(&two.paths.data).into_iter().chain(
            ["clear-saved-states.lock", "clear-pool.lock"].map(|name| two.paths.temp.join(name)),
        ) {
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            symlink("absent", &marker).unwrap();
            let reason = try_all().unwrap_err();
            assert!(reason.contains("pending recovery"), "{reason}");
            fs::remove_file(marker).unwrap();
        }
        let trust = anchor::path_in(&two.paths.data);
        fs::write(&trust, b"invalid").unwrap();
        assert!(try_all().is_err());
        fs::remove_file(&trust).unwrap();
        let files = crate::config::load_node_crypto("devnet", &two.paths.config).unwrap();
        let (pin, _) = crate::app::network::pinned_genesis(&files).unwrap();
        let conflict = anchor::AnchorRecord {
            chain_id: files.network.chain_id,
            genesis_hash: pin.genesis_hash,
            height: 1,
            block_id: heartwood_crypto::blocks::BlockId::from_bytes([42; 32]),
        };
        anchor::write(&trust, &conflict).unwrap();
        assert!(try_all().unwrap_err().contains("external finality"));
        fs::remove_file(&trust).unwrap();
        assert!(!backup.exists());
        let record = data.join("signing-record");
        fs::write(&record, b"latest bound").unwrap();
        let locks = try_all().unwrap();
        assert_eq!(locks.len(), 16);
        for node in &profiles {
            require_ready(&node.paths.data, 1).unwrap();
            assert!(signals::is_locked(&node.lock_path()).unwrap());
            assert!(signals::is_locked(&node.supervisor_lock_path()).unwrap());
        }
        assert_eq!(
            Reader::store_version(&Settings {
                path: backup.join("blockchain.db")
            })
            .unwrap(),
            4
        );
        assert_eq!(
            Reader::store_version(&Settings {
                path: backup.join("index.sqlite")
            })
            .unwrap(),
            i64::from(heartwood_database::sealing::INDEX_VERSION)
        );
        assert_eq!(
            Reader::store_version(&Settings {
                path: crate::app::indexer::index_path(data)
            })
            .unwrap(),
            i64::from(heartwood_database::sealing::SEALED_INDEX_VERSION)
        );
        let interrupted = data.parent().unwrap().join(".heartwood-0");
        fs::write(&interrupted, b"partial").unwrap();
        let image = stage(&one).unwrap();
        assert_eq!(fs::read(&interrupted).unwrap(), b"partial");
        let binary = data.parent().unwrap().join("heartwood");
        assert!(!binary.exists());
        image.install().unwrap();
        assert!(signals::is_locked(&one.lock_path()).unwrap());
        assert_eq!(
            binary.metadata().unwrap().len(),
            fs::metadata("/proc/self/exe").unwrap().len()
        );
        assert_eq!(binary.metadata().unwrap().mode() & 0o777, 0o700);
        drop(locks);
        assert!(!signals::is_locked(&one.lock_path()).unwrap());
        fs::write(&trust, b"invalid").unwrap();
        assert!(try_all().is_err());
        fs::remove_file(&trust).unwrap();
        drop(try_all().unwrap());
        assert_eq!(fs::read(record).unwrap(), b"latest bound");
    }

    pub(crate) fn fixture(name: &str) -> (Scratch, Value) {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let root = Scratch::new(name);
        let node = root.path().join("node1");
        let config = node.join("config");
        for dir in DIRS {
            fs::create_dir_all(node.join(dir)).unwrap();
        }
        for path in [root.path().to_owned(), node.clone()]
            .into_iter()
            .chain(DIRS.map(|d| node.join(d)))
        {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let options = GenerateOptions {
            network: "devnet".into(),
            seed: "fixture".into(),
            epoch: Some("2026-01-01T00:00:00Z".into()),
            profile: Profile::Devnet,
            hrp: None,
            ceremony_nonce: Some("ab".repeat(32)),
            token: None,
            symbol: None,
            explorer: None,
            out: config.clone(),
            chain_only: true,
            force: false,
            donation_validators: None,
            rounds_by_slot: true,
            fields_from: true,
            milestone_entries: vec!["1:finality.rulesFrom=true".parse().unwrap()],
        };
        heartwood_cli::network::generate(&options, &heartwood_kernel::clock::SystemClock).unwrap();
        fs::write(
            config.join("config.json"),
            br#"{"token":"node1","network":"devnet"}"#,
        )
        .unwrap();
        for f in [".env", "app.json", "peers.json"] {
            fs::write(config.join(f), "").unwrap();
        }
        let files = crate::config::load_node_crypto("devnet", &config).unwrap();
        let (id, _) = crate::app::network::pinned_genesis(&files).unwrap();
        let mut hashes = json!({});
        for name in FILES {
            hashes[name] = json!(hex::encode(&sha256(&fs::read(config.join(name)).unwrap())));
        }
        let pins = json!({
            "height": 1, "root": root.path(), "genesis": hex::encode(&id.genesis_hash),
            "ceremony": hex::encode(&id.ceremony_id), "epoch": files.network.epoch,
            "files": hashes, "profiles": {"node1": hashes}
        });
        (root, pins)
    }

    #[test]
    fn a_renamed_profile_or_changed_preset_never_touches_live_files() {
        let (root, pins) = fixture("development-pins");
        let node = root.path().join("node1");
        let store = node.join("data/blockchain.db");
        fs::write(&store, b"inert").unwrap();
        let run = |pins: &Value| profile(pins, 1, "node1", Role::Relay);
        run(&pins).unwrap();
        assert!(profile(&pins, 2, "node1", Role::Forger).is_err());
        assert!(profile(&pins, 1, "node2", Role::Relay).is_err());
        for key in ["root", "epoch", "ceremony", "genesis"] {
            let mut changed = pins.clone();
            changed[key] = json!("wrong");
            assert!(run(&changed).is_err());
        }
        for name in FILES {
            let file = node.join("config").join(name);
            let old = fs::read(&file).unwrap();
            fs::remove_file(&file).unwrap();
            assert!(run(&pins).is_err(), "{name}");
            fs::write(&file, [old.as_slice(), b" "].concat()).unwrap();
            assert!(run(&pins).is_err(), "{name}");
            fs::write(&file, old).unwrap();
        }
        run(&pins).unwrap();
        symlink(&store, node.join("data/alias")).unwrap();
        assert!(run(&pins).is_err());
        assert_eq!(fs::read(&store).unwrap(), b"inert");
    }
}
