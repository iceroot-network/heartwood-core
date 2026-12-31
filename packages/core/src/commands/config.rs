//! `heartwood config publish|forger|node-key`: an instance's configuration from the built-in
//! template, the validators' key file, and the relay's node key.
//!
//! `config forger` writes the validators' key file (`validators.json`) from `--address` and the
//! optional `--consensus-seed` or `--consensus-keystore` of each validator (generated when not
//! given). `--next-consensus-seed` adds the pending seed of one validator beside its enacted one,
//! and `--promote-consensus-seed` makes the pending seed the enacted one once the chain has
//! enacted its key. Group ID4-F1 owns this file.

use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_cli::Role;
use heartwood_cli::config::ConfigError;
use heartwood_cli::instance::InstanceFlags;
use zeroize::{Zeroize, Zeroizing};

/// A `config` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ConfigCommand {
    /// Write the configuration files from the built-in template.
    Publish(Publish),
    /// Write the validators' key file.
    Forger(Box<Forger>),
    /// Generate the relay's node key, or print its node id with --show-node-id.
    NodeKey(NodeKey),
}

/// The flags of `config node-key`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct NodeKey {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// Replace an existing node key file.
    #[arg(long)]
    pub force: bool,
    /// Write no new key: name the encrypted key file FILE of the configuration directory (made by
    /// `key new` or `key encrypt`) as the node key.
    #[arg(long, value_name = "FILE", conflicts_with = "show_node_id")]
    pub keystore: Option<String>,
    /// Write nothing: print the node id of the node key the file names, the id other nodes pin
    /// this node by. A node key in an encrypted key file is opened with its passphrase, typed at
    /// the terminal or read from `--passphrase-file`.
    #[arg(long = "show-node-id", conflicts_with = "force")]
    pub show_node_id: bool,
    /// With `--show-node-id`: read the passphrase from this private file instead of asking for it.
    #[arg(long = "passphrase-file", requires = "show_node_id")]
    pub passphrase_file: Option<std::path::PathBuf>,
}

/// The flags of `config publish`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Publish {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// Overwrite an existing configuration.
    #[arg(long)]
    pub force: bool,
}

/// The flags of `config forger`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Forger {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// A validator's address (once for each validator).
    #[arg(long)]
    pub address: Vec<String>,
    /// A validator's consensus seed (64 hexadecimal digits), in the order of the addresses;
    /// generated when none is given.
    #[arg(long = "consensus-seed")]
    pub consensus_seed: Vec<Zeroizing<String>>,
    /// A file that holds a validator's consensus seed (64 hexadecimal digits, or a JSON object with a
    /// `seed` member), in the order of the addresses; the file must be private to its user (mode
    /// 0600) and not a link.
    #[arg(long = "consensus-seed-file", value_name = "FILE")]
    pub consensus_seed_file: Vec<std::path::PathBuf>,
    /// A validator's encrypted key file for its consensus seed (a file of the configuration
    /// directory made by `key new` or `key encrypt`), in the order of the addresses.
    #[arg(long = "consensus-keystore")]
    pub consensus_keystore: Vec<String>,
    /// Add the pending consensus seed of the validator at `--address`, from the encrypted key
    /// file given.
    #[arg(long = "next-consensus-keystore")]
    pub next_consensus_keystore: Option<String>,
    /// Add the pending consensus seed of the validator at `--address`: the seed given, or a
    /// generated one.
    #[arg(long = "next-consensus-seed", num_args = 0..=1, default_missing_value = "")]
    pub next_consensus_seed: Option<Zeroizing<String>>,
    /// Make the pending consensus seed of the validator at `--address` its enacted seed.
    #[arg(long = "promote-consensus-seed")]
    pub promote_consensus_seed: bool,
    /// Replace an existing key file.
    #[arg(long)]
    pub force: bool,
}

/// Run `command`.
pub fn run(command: ConfigCommand) -> ExitCode {
    use heartwood_cli::config as c;
    match command {
        ConfigCommand::Publish(p) => super::on_instance(Role::Relay, &p.instance, |i| {
            c::publish(i, p.force).map(|done| print!("{done}"))
        }),
        ConfigCommand::NodeKey(n) if n.show_node_id => {
            super::on_instance(Role::Relay, &n.instance, |i| {
                show_node_id(
                    &i.paths.config,
                    &i.network,
                    &i.token,
                    n.passphrase_file.clone(),
                )
            })
        }
        ConfigCommand::NodeKey(n) => super::on_instance(Role::Relay, &n.instance, |i| {
            let file = i.paths.config.join(heartwood_cli::node_key::FILE_NAME);
            // A plaintext node key is written only on a devnet: the relay refuses one elsewhere.
            if n.keystore.is_none() && !heartwood_cli::config_forger::plaintext_allowed(&i.network)
            {
                let steps =
                    crate::app::relay::sealed_node_key_steps(&i.paths.config, &i.network, &i.token);
                return Err(c::ConfigError::Keys(format!(
                    "the network {} does not accept a plaintext node key, so nothing was written; {steps}",
                    i.network
                )));
            }
            let (id, public) = match &n.keystore {
                Some(name) => {
                    let existed = file.exists();
                    let id =
                        heartwood_cli::node_key::name_key_file(&i.paths.config, name, n.force)?;
                    println!(
                        "Wrote the node key file {} naming the key file {name}",
                        file.display()
                    );
                    if existed {
                        println!(
                            "The node key file it replaced may leave its bytes on the disk: delete any copy of a plain seed you keep"
                        );
                    }
                    (id, None)
                }
                None => {
                    let written = heartwood_cli::node_key::generate(&i.paths.config, n.force)?;
                    println!("Wrote the node key to {}", file.display());
                    (written.key_id, Some(written.public))
                }
            };
            println!("key id: {}", heartwood_primitives::hex::encode(&id.0));
            if let Some(public) = public {
                println!(
                    "public key: {}",
                    heartwood_primitives::hex::encode(public.as_bytes())
                );
                // The id other nodes pin this node by (`pinnedPeers`), as the node's own log shows it.
                println!("node id: {}", heartwood_p2p::tls::NodeId::of(&public));
            }
            Ok::<(), c::ConfigError>(())
        }),
        ConfigCommand::Forger(f) => {
            let flags = f.instance.clone();
            super::on_instance(Role::Relay, &flags, |i| {
                forger(&f, &i.paths.config, &i.network)
            })
        }
    }
}

/// `config node-key --show-node-id`: the node id of the relay's node key, alone on one line. The
/// key is opened as the relay opens it at start (the same checks, the passphrase asked for at the
/// terminal or read from `passphrase_file`, the process made undumpable first) and its node id is
/// the one the relay's log shows; nothing is written and no key material is printed.
fn show_node_id(
    config_dir: &std::path::Path,
    network: &str,
    token: &str,
    passphrase_file: Option<std::path::PathBuf>,
) -> Result<(), crate::app::relay::RelayError> {
    let unlock = crate::unlock::Unlocker::new(passphrase_file);
    let key = crate::app::relay::open_node_key(config_dir, network, token, &unlock)?;
    println!("{}", key.node_id());
    Ok(())
}

fn plaintext_refusal(network: &str, from_command_line: bool, flag: &str) -> ConfigError {
    let refusal = heartwood_cli::config_forger::plaintext_refusal_for(network, flag);
    if from_command_line {
        ConfigError::Keys(format!(
            "{refusal}. Treat the seed you typed as exposed and make a new one, since the seed may be in the shell history or the process list."
        ))
    } else {
        refusal
    }
}

/// Why a write over the key file of `config_dir` needs `--force`, and what a forced write of
/// `addresses` drops: the other validators and every pending key.
fn forced_write_refusal(config_dir: &std::path::Path, addresses: &[String]) -> ConfigError {
    use heartwood_cli::config_forger as v2;
    let file = v2::path(config_dir);
    let mut dropped = Vec::new();
    let shown = v2::describe(config_dir);
    for shown in shown.as_deref().unwrap_or_default() {
        let kept = addresses
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&shown.address));
        match (&shown.enacted, kept) {
            (_, false) => dropped.push(format!("the validator {}", shown.address)),
            (Some((id, _)), true) => dropped.push(format!(
                "the active key {} of {} (unless this command gives that key again)",
                heartwood_primitives::hex::encode(&id.0),
                shown.address
            )),
            (None, true) => {}
        }
        if shown.pending.is_some() {
            dropped.push(format!("the pending key of {}", shown.address));
        }
    }
    let drops = match (shown, dropped.is_empty()) {
        (Err(error), _) => format!(" It cannot tell what --force would drop: {error}."),
        (Ok(_), true) => String::new(),
        (Ok(_), false) => format!(" It would drop {}.", dropped.join(", ")),
    };
    ConfigError::Keys(format!(
        "{} exists. Use --force to replace it: --force writes the whole validator list from this command's --address entries only.{drops} To add a pending key, use `config forger --address ADDRESS --next-consensus-keystore FILE` instead; to rewrite the list, name every validator you keep and re-add pending keys after.",
        file.display()
    ))
}

/// `config forger` for the key file in `config_dir`.
fn forger(f: &Forger, config_dir: &std::path::Path, network: &str) -> Result<(), ConfigError> {
    use heartwood_cli::config_forger as v2;
    let refuse = |message: &str| Err(ConfigError::Keys(message.to_owned()));
    // Plaintext secrets are written only on a devnet.
    let refused_for = (!v2::plaintext_allowed(network)).then_some(network);
    let addresses = &f.address;
    if let Some(name) = &f.next_consensus_keystore {
        let [address] = addresses.as_slice() else {
            return refuse("--next-consensus-keystore takes exactly one --address");
        };
        if f.promote_consensus_seed
            || f.force
            || f.next_consensus_seed.is_some()
            || !f.consensus_seed.is_empty()
            || !f.consensus_seed_file.is_empty()
            || !f.consensus_keystore.is_empty()
        {
            return refuse("--next-consensus-keystore stands alone beside --address");
        }
        let id = v2::add_next_consensus_keystore(config_dir, address, name)?;
        println!("Added the pending consensus seed of {address} from the key file {name}");
        println!("key id: {}", heartwood_primitives::hex::encode(&id.0));
        return Ok(());
    }
    if let Some(seed) = &f.next_consensus_seed {
        let [address] = addresses.as_slice() else {
            return refuse("--next-consensus-seed takes exactly one --address");
        };
        if f.promote_consensus_seed
            || f.force
            || !f.consensus_seed.is_empty()
            || !f.consensus_seed_file.is_empty()
            || !f.consensus_keystore.is_empty()
        {
            return refuse("--next-consensus-seed stands alone beside --address");
        }
        let given = Some(seed.as_str()).filter(|seed| !seed.is_empty());
        if let Some(network) = refused_for {
            let flag = "--next-consensus-keystore";
            return Err(plaintext_refusal(network, given.is_some(), flag));
        }
        let id = v2::add_next_consensus_seed_for(config_dir, address, given, None)?;
        println!("Added the pending consensus seed of {address}");
        println!("key id: {}", heartwood_primitives::hex::encode(&id.0));
        return Ok(());
    }
    if f.promote_consensus_seed {
        let [address] = addresses.as_slice() else {
            return refuse("--promote-consensus-seed takes exactly one --address");
        };
        if f.force
            || !f.consensus_seed.is_empty()
            || !f.consensus_seed_file.is_empty()
            || !f.consensus_keystore.is_empty()
        {
            return refuse("--promote-consensus-seed stands alone beside --address");
        }
        let id = v2::promote_pending_consensus_seed(config_dir, address)?;
        println!(
            "The consensus key {} of {address} is now the enacted seed",
            heartwood_primitives::hex::encode(&id.0)
        );
        return Ok(());
    }
    let (seeds, files) = (f.consensus_seed.len(), f.consensus_seed_file.len());
    let sealed_seeds = f.consensus_keystore.len();
    let counts = |count: usize| count == 0 || count == addresses.len();
    if ![seeds, files, sealed_seeds].into_iter().all(counts) {
        return refuse(
            "give none of --consensus-seed, --consensus-seed-file and --consensus-keystore, or one of each you use for every --address",
        );
    }
    if seeds > 0 && files > 0 {
        return refuse("give the seeds as --consensus-seed or as --consensus-seed-file, not both");
    }
    // A plain seed, given or in a file, is refused outside a devnet before a seed file is read.
    if let Some(network) = refused_for.filter(|_| seeds > 0 || files > 0) {
        return Err(plaintext_refusal(
            network,
            seeds > 0,
            "--consensus-keystore",
        ));
    }
    // A seed file is read through the checked descriptor: private to its user, no link.
    let from_files = f
        .consensus_seed_file
        .iter()
        .map(|file| v2::seed_from_file(file))
        .collect::<Result<Vec<_>, _>>()?;
    let mut validators: Vec<v2::ValidatorFlags> = addresses
        .iter()
        .enumerate()
        .map(|(at, address)| v2::ValidatorFlags {
            address: Some(address.clone()),
            consensus_seed: f
                .consensus_seed
                .get(at)
                .or_else(|| from_files.get(at))
                .map(|seed| seed.as_str().to_owned()),
            consensus_keystore: f.consensus_keystore.get(at).cloned(),
        })
        .collect();
    let written = v2::write_for(config_dir, &validators, f.force, refused_for);
    for validator in &mut validators {
        validator.consensus_seed.zeroize();
    }
    if let Err(ConfigError::Exists { .. }) = written {
        return Err(forced_write_refusal(config_dir, addresses));
    }
    written?;
    println!("Wrote the key file to {}", v2::path(config_dir).display());
    for shown in v2::describe(config_dir)? {
        println!("validator {}", shown.address);
        if let Some((id, public)) = shown.enacted {
            println!(
                "  consensus key id: {}",
                heartwood_primitives::hex::encode(&id.0)
            );
            println!("  consensus public key: {public}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("heartwood-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_file(dir: &std::path::Path, name: &str, seed: u8, mode: u32) -> std::path::PathBuf {
        let file = dir.join(name);
        std::fs::write(&file, heartwood_primitives::hex::encode(&[seed; 32])).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        file
    }

    fn flags(addresses: &[u8], files: Vec<std::path::PathBuf>) -> Forger {
        let address = |n: &u8| {
            heartwood_primitives::Address::from_bytes([*n; 32])
                .to_text(heartwood_primitives::Hrp::Tice)
        };
        Forger {
            address: addresses.iter().map(address).collect(),
            consensus_seed_file: files,
            ..Forger::default()
        }
    }

    #[test]
    fn a_seed_file_gives_the_validators_consensus_seed() {
        let dir = dir("seed-file");
        let config = dir.join("config");
        let file = seed_file(&dir, "one.seed", 5, 0o600);
        forger(&flags(&[1], vec![file]), &config, "devnet").unwrap();
        let shown = heartwood_cli::config_forger::describe(&config).unwrap();
        let key = MlDsaSeed::from_bytes(Zeroizing::new([5; 32])).public_key();
        assert_eq!(
            shown[0].enacted.as_ref().map(|(id, _)| *id),
            Some(key.key_id())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_file_beside_a_pending_seed_flag_is_refused_before_anything_is_written() {
        let dir = dir("pending-keystore");
        let config = dir.join("config");
        let next = Forger {
            next_consensus_seed: Some(Zeroizing::new(String::new())),
            consensus_keystore: vec!["k3.json".into()],
            ..flags(&[1], vec![])
        };
        let promote = Forger {
            promote_consensus_seed: true,
            consensus_keystore: vec!["k3.json".into()],
            ..flags(&[1], vec![])
        };
        // --force replaces a whole key file and has no meaning beside a pending key.
        let forced = |f: Forger| Forger {
            force: true,
            consensus_keystore: Vec::new(),
            ..f
        };
        let sealed = Forger {
            next_consensus_keystore: Some("k4.json".into()),
            ..flags(&[1], vec![])
        };
        for (f, flag) in [
            (forced(next.clone()), "--next-consensus-seed"),
            (forced(promote.clone()), "--promote-consensus-seed"),
            (forced(sealed), "--next-consensus-keystore"),
            (next, "--next-consensus-seed"),
            (promote, "--promote-consensus-seed"),
        ] {
            let refused = forger(&f, &config, "devnet").unwrap_err().to_string();
            assert!(
                refused.contains(&format!("{flag} stands alone beside --address")),
                "{refused}"
            );
            assert!(!config.join("validators.json").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_seed_file_others_can_read_or_a_count_that_does_not_fit_is_refused() {
        let dir = dir("seed-file-refused");
        let config = dir.join("config");
        let wide = seed_file(&dir, "wide.seed", 5, 0o644);
        let refused = forger(&flags(&[1], vec![wide]), &config, "devnet");
        assert!(refused.is_err());
        assert!(!config.join("validators.json").exists());
        let one = seed_file(&dir, "one.seed", 6, 0o600);
        let counted = forger(&flags(&[1, 2], vec![one]), &config, "devnet");
        assert!(counted.is_err());
        assert!(!config.join("validators.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_seed_file_is_refused_as_plaintext_before_it_is_read_outside_a_devnet() {
        let dir = dir("seed-file-network");
        let config = dir.join("config");
        // A file others can read would be refused for its mode if it were read; the network's
        // refusal comes first.
        let wide = seed_file(&dir, "wide.seed", 5, 0o644);
        let refused = forger(&flags(&[1], vec![wide]), &config, "mainnet").unwrap_err();
        assert!(
            refused.to_string().contains("does not accept plaintext"),
            "{refused}"
        );
        assert!(!config.join("validators.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pending_seed_refused_as_plaintext_names_the_pending_key_files_flag() {
        let dir = dir("pending-plaintext");
        let config = dir.join("config");
        let next = Forger {
            next_consensus_seed: Some(Zeroizing::new(String::new())),
            ..flags(&[1], vec![])
        };
        let refused = forger(&next, &config, "testnet").unwrap_err().to_string();
        assert!(refused.contains("does not accept plaintext"), "{refused}");
        assert!(
            refused.contains("`config forger --address ADDRESS --next-consensus-keystore FILE`"),
            "{refused}"
        );
        assert!(
            !refused.contains("ADDRESS --consensus-keystore"),
            "{refused}"
        );
        // The active key's refusal still names the active key's flag.
        let active = seed_file(&dir, "active.seed", 5, 0o600);
        let refused = forger(&flags(&[1], vec![active]), &config, "testnet").unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("ADDRESS --consensus-keystore FILE"),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_write_over_the_key_file_without_force_says_what_force_would_drop() {
        let dir = dir("force-drops");
        let config = dir.join("config");
        let (one, two) = (
            seed_file(&dir, "1.seed", 5, 0o600),
            seed_file(&dir, "2.seed", 6, 0o600),
        );
        forger(&flags(&[1, 2], vec![one, two]), &config, "devnet").unwrap();
        let address = flags(&[1, 2], vec![]).address;
        let next = Forger {
            next_consensus_seed: Some(Zeroizing::new(String::new())),
            ..flags(&[1], vec![])
        };
        forger(&next, &config, "devnet").unwrap();
        let before = std::fs::read(config.join("validators.json")).unwrap();
        let three = seed_file(&dir, "3.seed", 7, 0o600);
        let refused = forger(&flags(&[1], vec![three]), &config, "devnet")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("--force"), "{refused}");
        assert!(refused.contains("whole"), "{refused}");
        assert!(refused.contains(&address[1]), "{refused}");
        assert!(
            refused.contains(&format!("pending key of {}", address[0])),
            "{refused}"
        );
        assert_eq!(
            before,
            std::fs::read(config.join("validators.json")).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The refusal names the active key that a forced write would replace too, and says why it
    /// cannot name what would go when the key file does not read.
    #[test]
    fn a_write_over_the_key_file_without_force_names_the_active_key_or_why_it_cannot_tell() {
        let dir = dir("force-active");
        let config = dir.join("config");
        let one = seed_file(&dir, "1.seed", 5, 0o600);
        forger(&flags(&[1], vec![one]), &config, "devnet").unwrap();
        let address = &flags(&[1], vec![]).address[0];
        let active = MlDsaSeed::from_bytes(Zeroizing::new([5; 32])).public_key();
        let active = heartwood_primitives::hex::encode(&active.key_id().0);
        let two = seed_file(&dir, "2.seed", 6, 0o600);
        let refused = forger(&flags(&[1], vec![two.clone()]), &config, "devnet")
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains(&format!("the active key {active} of {address}")),
            "{refused}"
        );
        let file = config.join("validators.json");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let refused = forger(&flags(&[1], vec![two]), &config, "devnet")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("--force"), "{refused}");
        assert!(
            refused.contains("cannot tell what --force would drop"),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plain_seed_on_a_public_network_is_refused_with_the_exposure_notice() {
        use super::super::{Command, parse};

        let dir = dir("seed-exposure");
        let config = dir.join("config");
        let address = &flags(&[1], vec![]).address[0];
        let seed = "0b".repeat(32);
        for flag in ["--consensus-seed", "--next-consensus-seed"] {
            let args = [
                "heartwood",
                "config",
                "forger",
                "--address",
                address,
                flag,
                &seed,
            ];
            let Command::Config(ConfigCommand::Forger(f)) =
                parse(args.into_iter().map(Into::into).collect()).unwrap()
            else {
                panic!("expected config forger");
            };
            let refused = forger(&f, &config, "mainnet").unwrap_err().to_string();
            assert!(refused.contains("does not accept plaintext"), "{refused}");
            assert!(
                refused.contains("Treat the seed you typed as exposed and make a new one"),
                "{refused}"
            );
            assert!(refused.contains("shell history"), "{refused}");
            assert!(refused.contains("process list"), "{refused}");
            assert!(!refused.contains(&seed));
            assert!(!config.join("validators.json").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
