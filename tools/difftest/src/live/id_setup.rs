//! Bringing the devnet of a run up: `heartwood devnet init`, the edits of the node trees that the
//! run needs (the directory of the digest files, the sentry layout of S-ID-L16), and
//! `heartwood devnet start`. Built, not run.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::dist::{self, Layout};
use super::driver::{Clock, DEVNET_TIMEOUT, Manifest, Shell, SystemClock, Tools, devnet_args};
use super::run::{CEREMONY, Genesis, Res, RunSpec};
use super::sentry;

/// The seconds from `init` to the network epoch: long enough for the edits and the start, so that
/// `start` does not make the chain again with a later epoch.
pub const EPOCH_DELAY: u32 = 120;

/// The same for the distribution genesis, whose 63 requests, two assemblies and verification are
/// made between `init` and the start. The ceremony is signed for the epoch `init` chose, so the
/// epoch cannot be moved afterwards.
pub const DIST_EPOCH_DELAY: u32 = 240;

/// What a run is brought up with.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The programs.
    pub tools: Tools,
    /// The devnet's root.
    pub root: PathBuf,
    /// The run.
    pub spec: RunSpec,
    /// The forgers that fail over (`node:host,host`).
    pub failover: Vec<String>,
    /// The environment the nodes start with (a fault build's switch).
    pub env: Vec<(String, String)>,
    /// The genesis the chain starts from: the run's own, or the one the caller chose where the
    /// run allows a choice (`id-e`).
    pub genesis: Genesis,
    /// Where the distribution ceremony's keys, seeds and request files are made
    /// (`GENESIS=distribution`); beside the devnet's root, in the run directory.
    pub ceremony: PathBuf,
}

impl Setup {
    /// The setup of `spec`: the failover layout of S-ID-L11 when the run carries it.
    pub fn of(tools: Tools, root: PathBuf, spec: RunSpec) -> Setup {
        // Node 2's forger uses its own relay first, then a relay-only node that hosts no validator.
        let failover = spec
            .failover_host()
            .map(|host| format!("2:2,{host}"))
            .into_iter()
            .collect();
        let ceremony = root.with_file_name(CEREMONY);
        let genesis = spec.run.genesis();
        Setup {
            tools,
            root,
            spec,
            failover,
            env: Vec::new(),
            genesis,
            ceremony,
        }
    }

    /// The genesis the run starts from.
    pub fn genesis(&self) -> Genesis {
        self.genesis
    }

    /// The arguments of `devnet init`.
    pub fn init_args(&self) -> Vec<String> {
        let mut rest: Vec<String> = [
            "init",
            "--validators",
            &self.spec.nodes.to_string(),
            "--relays",
            &self.spec.relay_only_nodes().to_string(),
            "--seed",
            &self.spec.chain_seed(),
            "--epoch-delay",
            &match self.genesis() {
                Genesis::Development => EPOCH_DELAY,
                Genesis::Distribution => DIST_EPOCH_DELAY,
            }
            .to_string(),
            "--log-level",
            "info",
            "--force",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for f in &self.failover {
            rest.push("--failover".to_owned());
            rest.push(f.clone());
        }
        devnet_args(
            &self.root,
            &rest.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }
}

/// The line that points a relay at its directory of digest files.
pub fn digest_env_line(node_dir: &Path) -> String {
    format!(
        "HEARTWOOD_DIFFTEST_DIR={}\n",
        node_dir.join("difftest").display()
    )
}

/// Add the digest directory to the `.env` of node `k` and make the directory (mode 0700).
pub fn add_digest_dir(root: &Path, k: u32) -> Res<()> {
    let node_dir = root.join(format!("node{k}"));
    let env = node_dir.join("config").join(".env");
    let mut text = fs::read_to_string(&env).map_err(|e| format!("{}: {e}", env.display()))?;
    if !text.contains("HEARTWOOD_DIFFTEST_DIR=") {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&digest_env_line(&node_dir));
        fs::write(&env, text).map_err(|e| format!("{}: {e}", env.display()))?;
    }
    let dir = node_dir.join("difftest");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Write the sentry layout into the node trees under `root`: each node's p2p options and peers.
pub fn write_sentry_layout(root: &Path, prefix: [u8; 3], nodes: &[u32]) -> Res<()> {
    for (k, edit) in sentry::sentry_layout(prefix, nodes)? {
        let config = root.join(format!("node{k}")).join("config");
        let app_path = config.join("app.json");
        let mut app: Value = read_json(&app_path)?;
        sentry::apply(&mut app, &edit.p2p)?;
        write_json(&app_path, &app)?;
        let peers_path = config.join("peers.json");
        let peers = sentry::filter_peers(&read_json(&peers_path)?, prefix, &edit.peers)?;
        write_json(&peers_path, &peers)?;
    }
    Ok(())
}

fn read_json(path: &Path) -> Res<Value> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_json(path: &Path, value: &Value) -> Res<()> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n";
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Create the devnet of the run, edit its trees and start it; the manifest it leaves (read after
/// the start, which may have made the chain again with a later epoch).
pub fn bring_up<S: Shell>(shell: &mut S, setup: &Setup) -> Res<Manifest> {
    bring_up_at(shell, setup, &SystemClock)
}

/// [`bring_up`] with the clock that judges how much of the epoch is left. The distribution genesis
/// is made after `init`, for the epoch `init` chose, and the chain is started with `--keep-epoch`
/// (a start that made the chain again would write the development chain over it).
pub fn bring_up_at<S: Shell, C: Clock>(shell: &mut S, setup: &Setup, clock: &C) -> Res<Manifest> {
    let run = |shell: &mut S, args: Vec<String>, envs: &[(String, String)]| -> Res<()> {
        let out = shell.run(&setup.tools.heartwood, &args, envs, DEVNET_TIMEOUT)?;
        if out.code == Some(0) {
            Ok(())
        } else {
            Err(format!(
                "{}: exit {:?}: {}",
                args.join(" "),
                out.code,
                out.stderr.trim()
            ))
        }
    };
    // A ceremony directory that exists is an earlier run's, with its keys: it is checked before
    // `init --force` removes that run's devnet, and never reused or removed here.
    if setup.genesis() == Genesis::Distribution && setup.ceremony.exists() {
        return Err(format!(
            "{} exists, the ceremony of an earlier run: move it away to run again (nothing was changed)",
            setup.ceremony.display()
        ));
    }
    run(shell, setup.init_args(), &[])?;
    let manifest = read_manifest(&setup.root)?;
    for k in manifest.numbers() {
        add_digest_dir(&setup.root, k)?;
    }
    if setup.spec.sentry_layout() {
        write_sentry_layout(&setup.root, manifest.prefix, &manifest.numbers())?;
    }
    let mut start = vec!["start"];
    if setup.genesis() == Genesis::Distribution {
        let layout = Layout::new(setup.ceremony.clone());
        let name = setup.spec.run.name();
        let (heartwood, root) = (&setup.tools.heartwood, &setup.root);
        dist::build(shell, clock, heartwood, root, &layout, name, &manifest.epoch).map_err(
            |error| {
                format!(
                    "{error} (the ceremony's files are in {}: move that directory away before a new run)",
                    layout.root.display()
                )
            },
        )?;
        let left = super::cmd::epoch_ms(&manifest.epoch)? - clock.now_ms();
        if left < dist::EPOCH_LEAD_MS {
            return Err(format!(
                "only {left} ms are left to the epoch {} once the chain is in place: the forgers would start after it; raise DIST_EPOCH_DELAY",
                manifest.epoch
            ));
        }
        start.push("--keep-epoch");
    }
    run(shell, devnet_args(&setup.root, &start), &setup.env)?;
    read_manifest(&setup.root)
}

/// The manifest of the devnet in `root`.
pub fn read_manifest(root: &Path) -> Res<Manifest> {
    let path = root.join("devnet.json");
    Manifest::parse(&fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::driver::Output;
    use crate::live_id::run::RunId;
    use serde_json::json;
    use std::path::PathBuf;
    use std::time::Duration;

    fn tools() -> Tools {
        Tools {
            heartwood: "/bin/heartwood".into(),
            txgen: "/bin/txgen".into(),
        }
    }

    #[test]
    fn id_b_asks_for_two_sentry_relays_and_the_failover_layout_and_id_a_for_neither() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let b = Setup::of(tools(), "/r".into(), RunSpec::standard(RunId::IdB)).init_args();
        let text = b.join(" ");
        assert!(
            text.starts_with(
                "devnet --dir /r init --validators 5 --relays 2 --seed id-b --epoch-delay 120"
            ),
            "{text}"
        );
        assert!(text.ends_with("--force --failover 2:2,7"), "{text}");
        let a = Setup::of(tools(), "/r".into(), RunSpec::standard(RunId::IdA))
            .init_args()
            .join(" ");
        assert!(a.contains("--relays 0") && !a.contains("--failover"), "{a}");
    }

    #[test]
    fn the_failover_names_a_relay_only_node_as_the_fallback_of_node_2_and_the_relay_count_includes_it()
     {
        let init = |list: &str| {
            let spec = RunSpec::new(
                RunId::IdB,
                5,
                53,
                3,
                crate::live_id::run::parse_scenarios(list).unwrap(),
            )
            .unwrap();
            Setup::of(tools(), "/r".into(), spec).init_args().join(" ")
        };
        // The fallback is a node after the five validator nodes, which hosts no validator, and
        // node 3's relay is not in the failover.
        let with_sentries = init("L11,L16");
        assert!(with_sentries.contains("--relays 2 "), "{with_sentries}");
        assert!(
            with_sentries.ends_with("--failover 2:2,7"),
            "{with_sentries}"
        );
        // L11 alone adds one relay-only node, and the fallback is that node.
        let alone = init("L11");
        assert!(alone.contains("--relays 1 "), "{alone}");
        assert!(alone.ends_with("--failover 2:2,6"), "{alone}");
        // Without L11 there is no failover, with or without sentries.
        let sentries = init("L16");
        assert!(sentries.contains("--relays 2 ") && !sentries.contains("--failover"));
        let setup = Setup::of(tools(), "/r".into(), RunSpec::standard(RunId::IdB));
        assert_eq!(setup.failover, vec!["2:2,7".to_owned()]);
    }

    #[test]
    fn the_genesis_of_a_setup_is_the_runs_own_and_a_choice_moves_the_epoch_delay_only() {
        let mut setup = Setup::of(tools(), "/r".into(), RunSpec::standard(RunId::IdE));
        assert_eq!(setup.genesis(), Genesis::Development);
        let plain = setup.init_args().join(" ");
        assert!(plain.contains("--epoch-delay 120"), "{plain}");
        assert!(!plain.contains("--genesis"), "{plain}");
        setup.genesis = Genesis::Distribution;
        let text = setup.init_args().join(" ");
        assert!(text.contains("--epoch-delay 240"), "{text}");
        assert!(!text.contains("--genesis"), "{text}");
        let dist = Setup::of(tools(), "/r".into(), RunSpec::standard(RunId::IdDist));
        assert_eq!(dist.genesis(), Genesis::Distribution);
    }

    #[test]
    fn the_flood_arm_with_sentries_and_the_rerun_get_two_sentry_relays_and_the_open_arm_none() {
        for (run, relays) in [(RunId::IdC, 2), (RunId::IdD, 0), (RunId::IdE, 2)] {
            let text = Setup::of(tools(), "/r".into(), RunSpec::standard(run))
                .init_args()
                .join(" ");
            assert!(text.contains(&format!("--relays {relays} ")), "{text}");
            assert!(!text.contains("--failover"), "{text}");
        }
    }

    struct Fake(Vec<String>, PathBuf);

    impl Shell for Fake {
        fn run(
            &mut self,
            _: &Path,
            args: &[String],
            envs: &[(String, String)],
            _: Duration,
        ) -> Res<Output> {
            self.0
                .push(format!("{} env={}", args[3..].join(" "), envs.len()));
            if args[3] == "init" {
                // The devnet's files, as `init` leaves them: the manifest and two node trees.
                let manifest = json!({ "epoch": "2026-11-01T10:00:00Z", "genesisHash": "ab", "addressPrefix": "127.0.0",
                    "nodes": (1..=7).map(|k| json!({ "node": k, "address": format!("127.0.0.{}", 10 + k), "forgerAddress": null,
                        "validators": [], "nodeId": format!("n{k}") })).collect::<Vec<_>>() });
                fs::create_dir_all(&self.1).unwrap();
                fs::write(self.1.join("devnet.json"), manifest.to_string()).unwrap();
                for k in 1..=7 {
                    let config = self.1.join(format!("node{k}")).join("config");
                    fs::create_dir_all(&config).unwrap();
                    fs::write(config.join(".env"), "HEARTWOOD_LOG_LEVEL=info").unwrap();
                    fs::write(config.join("app.json"), json!({ "relay": { "plugins": [{ "package": "heartwood-p2p", "options": {} }] } }).to_string()).unwrap();
                    let peers: Vec<Value> = (1..=7).filter(|j| *j != k).map(|j| json!({ "ip": format!("127.0.0.{}", 10 + j), "port": 27668, "nodeId": "x" })).collect();
                    fs::write(
                        config.join("peers.json"),
                        json!({ "list": peers }).to_string(),
                    )
                    .unwrap();
                }
            }
            Ok(Output {
                code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn bring_up_inits_edits_the_trees_and_starts_with_the_runs_environment() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let root = std::env::temp_dir().join(format!("id-setup-test-{}", std::process::id()));
        let mut setup = Setup::of(tools(), root.clone(), RunSpec::standard(RunId::IdB));
        setup.env.push(("HEARTWOOD_FAULT".into(), "1".into()));
        let mut shell = Fake(Vec::new(), root.clone());
        let manifest = bring_up(&mut shell, &setup).unwrap();
        assert_eq!(manifest.numbers().len(), 7);
        assert_eq!(shell.0.len(), 2);
        assert!(shell.0[0].starts_with("init ") && shell.0[0].ends_with("env=0"));
        assert_eq!(shell.0[1], "start env=1");
        let env = fs::read_to_string(root.join("node3/config/.env")).unwrap();
        assert!(
            env.contains(&format!(
                "HEARTWOOD_DIFFTEST_DIR={}",
                root.join("node3/difftest").display()
            )),
            "{env}"
        );
        assert!(root.join("node3/difftest").is_dir());
        let app: Value = read_json(&root.join("node5/config/app.json")).unwrap();
        assert_eq!(
            app["relay"]["plugins"][0]["options"]["relayRole"],
            "private"
        );
        let peers = read_json(&root.join("node2/config/peers.json")).unwrap();
        assert_eq!(
            peers["list"].as_array().unwrap().len(),
            5,
            "node 2 keeps every peer but node 5 and itself"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    struct At(i64);

    impl Clock for At {
        fn now_ms(&self) -> i64 {
            self.0
        }

        fn sleep_ms(&self, _: u64) {}
    }

    use crate::live_id::dist::fake::FakeCli;

    const DIST_EPOCH: &str = "2026-11-04T10:00:00Z";

    fn dist_setup(name: &str) -> Setup {
        let root = std::env::temp_dir()
            .join(format!("id-setup-dist-{}-{name}", std::process::id()))
            .join("devnet");
        let _ = fs::remove_dir_all(root.parent().unwrap());
        Setup::of(tools(), root, RunSpec::standard(RunId::IdDist))
    }

    fn words(call: &[String]) -> String {
        call.iter()
            .map(String::as_str)
            .filter(|a| !a.starts_with('/'))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn the_distribution_run_inits_makes_the_genesis_and_starts_with_the_epoch_it_kept() {
        assert!(std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"));
        let setup = dist_setup("run");
        assert_eq!(setup.genesis(), Genesis::Distribution);
        assert_eq!(setup.ceremony, setup.root.with_file_name(CEREMONY));
        let init = words(&setup.init_args());
        assert!(
            init.starts_with(
                "devnet --dir init --validators 5 --relays 0 --seed id-dist --epoch-delay 240"
            ),
            "{init}"
        );
        assert!(!init.contains("--failover"), "{init}");
        let mut cli = FakeCli::new(DIST_EPOCH);
        let epoch = super::super::cmd::epoch_ms(DIST_EPOCH).unwrap();
        let manifest = bring_up_at(&mut cli, &setup, &At(epoch - 100_000)).unwrap();
        assert_eq!(manifest.nodes.len(), 5);
        assert_eq!(
            manifest.genesis_hash,
            crate::live_id::dist::sha_hex(b"fake genesis")
        );
        assert_eq!(cli.count(&["devnet", "init"]), 1);
        assert_eq!(cli.count(&["genesis", "ceremony"]), 1);
        assert_eq!(cli.count(&["genesis", "request"]), 63);
        assert_eq!(cli.count(&["genesis", "assemble"]), 2);
        assert_eq!(cli.count(&["genesis", "verify"]), 1);
        assert_eq!(cli.count(&["devnet", "start"]), 1);
        let start = cli.log.last().unwrap();
        assert!(
            words(start).ends_with("start --keep-epoch"),
            "the start comes last and keeps the epoch: {start:?}"
        );
        assert!(setup.ceremony.join("inputs/ceremony.json").is_file());
        assert!(setup.ceremony.join("seeds/v52/node.seed").is_file());
        // The digest directories are made, as in the development run.
        assert!(setup.root.join("node4/difftest").is_dir());
        fs::remove_dir_all(setup.root.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_distribution_run_is_not_started_when_the_ceremony_left_too_little_of_the_epoch() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let setup = dist_setup("late");
        let mut cli = FakeCli::new(DIST_EPOCH);
        let epoch = super::super::cmd::epoch_ms(DIST_EPOCH).unwrap();
        let error = bring_up_at(&mut cli, &setup, &At(epoch - 10_000)).unwrap_err();
        assert!(
            error.contains("DIST_EPOCH_DELAY") && error.contains("10000 ms"),
            "{error}"
        );
        assert_eq!(cli.count(&["devnet", "start"]), 0);
        fs::remove_dir_all(setup.root.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_failing_ceremony_command_stops_the_run_before_the_nodes_start() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let setup = dist_setup("fails");
        let mut cli = FakeCli::new(DIST_EPOCH);
        cli.fail_on = Some("genesis verify".to_owned());
        let epoch = super::super::cmd::epoch_ms(DIST_EPOCH).unwrap();
        let error = bring_up_at(&mut cli, &setup, &At(epoch - 100_000)).unwrap_err();
        assert!(
            error.contains("genesis verify") && error.contains("boom"),
            "{error}"
        );
        assert_eq!(cli.count(&["devnet", "start"]), 0);
        fs::remove_dir_all(setup.root.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_development_runs_make_no_genesis_and_start_as_before() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let mut shell = Fake(
            Vec::new(),
            std::env::temp_dir().join(format!("id-setup-dev-{}", std::process::id())),
        );
        let root = shell.1.clone();
        let setup = Setup::of(tools(), root.clone(), RunSpec::standard(RunId::IdA));
        assert_eq!(setup.genesis(), Genesis::Development);
        bring_up(&mut shell, &setup).unwrap();
        assert_eq!(shell.0.len(), 2);
        assert_eq!(
            shell.0[1], "start env=0",
            "no --keep-epoch and no ceremony command"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_ceremony_directory_that_exists_stops_the_run_before_init_removes_the_devnet() {
        assert!(
            std::env::var("ID_DEVNET_GO").as_deref() != Ok("yes"),
            "ID_DEVNET_GO is set: these tests must not run with it"
        );
        let setup = dist_setup("exists");
        fs::create_dir_all(&setup.ceremony).unwrap();
        let mut cli = FakeCli::new(DIST_EPOCH);
        let epoch = super::super::cmd::epoch_ms(DIST_EPOCH).unwrap();
        let error = bring_up_at(&mut cli, &setup, &At(epoch - 100_000)).unwrap_err();
        assert!(
            error.contains("exists") && error.contains("move it away"),
            "{error}"
        );
        assert!(cli.log.is_empty(), "not even init ran: {:?}", cli.log);
        fs::remove_dir_all(setup.root.parent().unwrap()).unwrap();
    }
}
