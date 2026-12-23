//! `config publish`: the template written into an empty directory and refused over an existing
//! one, its ports for each network, its component names and the indexer's profile, the private
//! directories, and the colon spellings of the `config` commands.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use heartwood_cli::argv::rewrite;
use heartwood_cli::config::{ConfigError, publish};
use heartwood_cli::env;
use heartwood_cli::seams::{Instance, Role};
use heartwood_kernel::config::app::{self, Role as AppRole};
use heartwood_kernel::paths::Paths;

/// The key every test writes: lower case and upper case spell it.
const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-config")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// An instance whose configuration directory is `root/config`, which is not made.
fn instance(root: &Path) -> Instance {
    Instance {
        token: "node1".into(),
        network: "devnet".into(),
        role: Role::Relay,
        paths: Paths {
            config: root.join("config"),
            data: root.join("data"),
            cache: root.join("cache"),
            log: root.join("log"),
            temp: root.join("temp"),
        },
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o777
}

#[test]
fn publish_names_where_the_crypto_files_come_from_for_the_network() {
    for (network, says, not) in [
        ("testnet", "join-bundle.tar.gz", "--chainOnly"),
        ("devnet-a", "network generate --chainOnly", "join bundle"),
        (
            "othernet",
            "copy this network's crypto files",
            "--chainOnly",
        ),
    ] {
        let mut instance = instance(&scratch(&format!("publish-{network}")));
        instance.network = network.into();
        let published = publish(&instance, false).unwrap();
        assert_eq!(published.network, network);
        let said = published.to_string();
        assert!(said.contains(says), "{network}: {said}");
        assert!(!said.contains(not), "{network}: {said}");
        let crypto = instance.paths.config.join("crypto");
        assert!(said.contains(&crypto.display().to_string()), "{said}");
    }
}

#[test]
fn publish_fills_an_empty_directory_and_refuses_an_existing_one_without_force() {
    let instance = instance(&scratch("publish"));
    let config = &instance.paths.config;
    let published = publish(&instance, false).unwrap();
    assert_eq!(&published.dir, config);
    let names: Vec<_> = published
        .files
        .iter()
        .map(|f| f.file_name().unwrap())
        .collect();
    assert_eq!(names, [".env", "app.json", "peers.json", "config.json"]);
    // The template holds no key file: `config forger` writes it. None of its files is secret.
    for name in [".env", "app.json", "peers.json", "config.json"] {
        assert_eq!(mode(&config.join(name)), 0o644, "{name}");
    }
    assert_eq!(
        fs::read_to_string(config.join("peers.json")).unwrap(),
        "{\n    \"list\": []\n}\n"
    );
    assert_eq!(
        fs::read_to_string(config.join("config.json")).unwrap(),
        "{\n    \"token\": \"node1\",\n    \"network\": \"devnet\"\n}\n"
    );
    // No crypto files: they come from `network generate --chainOnly` or a copy, as the output says.
    assert!(!config.join("crypto").exists());
    let said = published.to_string();
    assert!(said.contains("network generate --chainOnly"), "{said}");
    assert!(
        said.contains(&config.join("crypto").display().to_string()),
        "{said}"
    );
    // Nothing is left beside the files: no temporary file.
    assert_eq!(fs::read_dir(config).unwrap().count(), 4);

    // An existing directory is refused with the reference's text, and left as it was.
    fs::write(config.join("peers.json"), "{\"list\": [], \"changed\": 1}").unwrap();
    let refused = publish(&instance, false).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Please use the --force flag if you wish to overwrite the existing configuration"
    );
    assert!(
        fs::read_to_string(config.join("peers.json"))
            .unwrap()
            .contains("changed")
    );

    // `--force` writes the template's files over it and leaves every other file.
    fs::create_dir(config.join("crypto")).unwrap();
    fs::write(config.join("crypto/network.json"), "kept").unwrap();
    publish(&instance, true).unwrap();
    assert!(
        !fs::read_to_string(config.join("peers.json"))
            .unwrap()
            .contains("changed")
    );
    assert_eq!(
        fs::read_to_string(config.join("crypto/network.json")).unwrap(),
        "kept"
    );
}

#[test]
fn publish_fills_a_directory_that_exists_and_is_empty() {
    let instance = instance(&scratch("publish-empty"));
    fs::create_dir_all(&instance.paths.config).unwrap();
    publish(&instance, false).unwrap();
    assert_eq!(fs::read_dir(&instance.paths.config).unwrap().count(), 4);
}

#[test]
fn the_template_is_one_for_any_network_and_the_node_loads_it() {
    // The default ports of each network (`wire.md`): 7668 and 7669 on mainnet, 10,000 more on the
    // public test network and 20,000 more on a development network.
    for (network, p2p, _api) in [
        ("devnet", "27668", "27669"),
        ("devnet-lab", "27668", "27669"),
        ("testnet", "17668", "17669"),
        ("mainnet", "7668", "7669"),
        ("my-net_2", "7668", "7669"),
    ] {
        let mut instance = instance(&scratch(&format!("template-{network}")));
        instance.network = network.into();
        publish(&instance, false).unwrap();
        let config = &instance.paths.config;
        let json = fs::read_to_string(config.join("config.json")).unwrap();
        assert!(json.contains(network), "{json}");
        let text = fs::read_to_string(config.join(".env")).unwrap();
        let vars = env::parse(&text);
        let var = |key: &str| vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        assert_eq!(var("HEARTWOOD_P2P_PORT"), Some(p2p), "{network}");
        // The API reads no variable: its address is its entry's in `app.json`.
        assert!(
            vars.iter().all(|(k, _)| !k.starts_with("HEARTWOOD_API_")),
            "{network}: {text}"
        );
        assert_eq!(var("HEARTWOOD_LOG_LEVEL"), Some("debug"));
        // The node's loader takes the file: no variable in it is under an earlier name.
        let loaded = heartwood_kernel::config::env::load(config, config, "heartwood", []);
        assert!(loaded.is_ok(), "{loaded:?}");
        // Every profile the loader requires, and the core's is the relay's with the forger.
        let packages = |role| -> Vec<String> {
            let profile = app::load(config, role).unwrap();
            profile.plugins.into_iter().map(|p| p.package).collect()
        };
        let (relay, core) = (packages(AppRole::Relay), packages(AppRole::Core));
        assert_eq!(core[..relay.len()], relay[..]);
        assert_eq!(core.last().map(String::as_str), Some("heartwood-forger"));
        assert_eq!(packages(AppRole::Forger).last(), core.last());
        assert!(relay.iter().any(|p| p == "heartwood-api"));
        // Every component is named as the new node names it.
        let all = heartwood_kernel::config::names::COMPONENTS.map(|(_, name)| name);
        for role in [AppRole::Core, AppRole::Relay, AppRole::Forger] {
            assert!(
                packages(role)
                    .iter()
                    .all(|name| all.contains(&name.as_str()))
            );
        }
        // The indexer's profile is in the file, with the indexer in it.
        let file: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(config.join("app.json")).unwrap()).unwrap();
        let indexer: Vec<&str> = file["indexer"]["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["package"].as_str())
            .collect();
        assert!(indexer.contains(&"heartwood-indexer"), "{indexer:?}");
        // Its P2P listener has a port of its own, the number after the indexer's: the `.env`
        // names the relay's.
        let entry = (file["indexer"]["plugins"].as_array().unwrap().iter())
            .find(|p| p["package"] == "heartwood-p2p")
            .unwrap();
        let own = entry["options"]["server"]["port"].as_u64().unwrap();
        assert_eq!(own, p2p.parse::<u64>().unwrap() + 3, "{network}");
        let peers = heartwood_kernel::config::peers::load(config).unwrap();
        assert!(peers.list.is_empty() && peers.sources.is_empty());
    }
}

#[test]
fn a_directory_is_made_private_and_a_link_or_a_file_in_its_place_is_refused() {
    use heartwood_cli::config::make_private_dir;
    let root = scratch("private-dir");
    // A new directory, and the parents it needs, are 0700.
    let new = root.join("a/b/data");
    make_private_dir(&new).unwrap();
    assert_eq!(mode(&new), 0o700);
    assert_eq!(mode(&root.join("a")), 0o700);
    // One that exists with wider rights is narrowed.
    let wide = root.join("wide");
    fs::create_dir(&wide).unwrap();
    fs::set_permissions(&wide, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    make_private_dir(&wide).unwrap();
    assert_eq!(mode(&wide), 0o700);
    // A file, or a link (even to a directory), is not a directory to make private.
    let file = root.join("file");
    fs::write(&file, "").unwrap();
    assert!(make_private_dir(&file).is_err());
    let link = root.join("link");
    symlink(&wide, &link).unwrap();
    assert!(make_private_dir(&link).is_err());
}

#[test]
fn a_directory_of_another_user_is_not_narrowed() {
    use heartwood_cli::config::make_private_dir;
    // `/proc` belongs to the superuser and is never a directory to change; as the superuser the
    // case does not arise.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let before = mode(Path::new("/proc"));
    assert!(make_private_dir(Path::new("/proc")).is_err());
    assert_eq!(mode(Path::new("/proc")), before);
}

#[test]
fn publish_refuses_a_symbolic_link_in_place_of_a_file_and_leaves_its_target() {
    let root = scratch("publish-link");
    let instance = instance(&root);
    let config = &instance.paths.config;
    fs::create_dir_all(config).unwrap();
    let target = root.join("elsewhere.env");
    fs::write(&target, "KEPT=1\n").unwrap();
    symlink(&target, config.join(".env")).unwrap();
    // Even with `--force`: a link is refused, as the other writers of the instance refuse one.
    let refused = publish(&instance, true).unwrap_err();
    assert!(matches!(refused, ConfigError::Io { .. }), "{refused:?}");
    assert!(refused.to_string().contains("symbolic link"), "{refused}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "KEPT=1\n");
    assert!(
        fs::symlink_metadata(config.join(".env"))
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn every_colon_spelling_of_config_is_its_spaced_form() {
    let args = |words: &[&str]| -> Vec<std::ffi::OsString> {
        ["heartwood"].iter().chain(words).map(Into::into).collect()
    };
    let more = ["--network", "devnet", "--consensus-seed", KEY];
    for (colon, spaced) in [
        ("config:publish", &["config", "publish"][..]),
        ("config:forger", &["config", "forger"]),
        ("config:node-key", &["config", "node-key"]),
    ] {
        let colon = rewrite(args(&[&[colon][..], &more].concat()));
        assert_eq!(colon, args(&[spaced, &more].concat()), "{colon:?}");
    }
}
