//! The networks a release carries inside it: the public test network and mainnet each compile in
//! their `network.json`, `milestones.json` and genesis hash, so that a release cannot be pointed
//! at another network's genesis by a file; development networks read their files from the
//! configuration directory (`docs/spec/genesis.md`, Pinning).
//!
//! - **A development network** (`devnet`, `devnet-<name>`) is not embedded: its four files come
//!   from the directory, and its genesis hash is the one in its `network.json`.
//! - **The public test network and mainnet** are embedded. Until their genesis exists a release
//!   carries no text for them, and a start on either is refused ([`EmbeddedError::NoGenesis`]).
//!   When one is embedded, a directory that also holds `network.json` or `milestones.json` must
//!   hold exactly the embedded bytes, or the start is refused and names the file
//!   ([`EmbeddedError::Differs`]).
//! - **Where the public test network's texts come from.** The files of `networks/testnet/` at the
//!   root of this crate (`network.json` and `milestones.json` together, and optionally
//!   `checkpoint.json` and `peers.json`, the release's seeds) are compiled in when they are there
//!   (`build.rs` tells the compiler which are); a release built without them carries no genesis for
//!   `testnet`, as before. Adding the files is the whole change that gives a release its genesis:
//!   the genesis hash is the one in `network.json`, the genesis block stays the directory's and is
//!   checked against that hash. Mainnet has no such files yet and is always refused.
//! - **The release checkpoint** (`checkpoint.json`, optional): an embedded network carries its
//!   own or none. A directory copy must hold the embedded bytes ([`EmbeddedError::Differs`]), and a
//!   directory that holds one for a network that embeds none is refused
//!   ([`EmbeddedError::Unexpected`]): for an embedded network the release is the only source
//!   ([`resolve_checkpoint`]). A development network reads it from its directory.
//! - **A test profile** (`embedded-test`) stands in for an embedded network, so that the mechanism
//!   itself is tested. It exists in the kernel's own tests and in builds that enable the
//!   kernel's `difftest` seam, which no release build does (`make release-check`).
//!
//! Any other name is refused ([`EmbeddedError::Unknown`]): a network is a devnet, an embedded
//! network, or nothing a node starts on.

use std::sync::OnceLock;

use thiserror::Error;

use crate::config::crypto::{self, CryptoTexts};
use crate::config::peers;
use crate::network::is_devnet_network;

/// The names of the networks whose genesis is compiled into a release.
pub const EMBEDDED_NAMES: [&str; 2] = ["testnet", "mainnet"];

/// The name of the test profile.
#[cfg(any(test, feature = "difftest"))]
pub const TEST_PROFILE: &str = "embedded-test";

/// A network compiled into the release: the texts of its crypto files and its pinned genesis hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedNetwork {
    /// The network's name.
    pub name: &'static str,
    /// The text of `network.json`.
    pub network: &'static str,
    /// The text of `milestones.json`.
    pub milestones: &'static str,
    /// The pinned genesis hash.
    pub genesis_hash: [u8; 32],
    /// The text of `checkpoint.json`, when the release carries a checkpoint for the network.
    pub checkpoint: Option<&'static str>,
    /// The text of the release's seeds, in the form of `peers.json`, when it carries any.
    pub peers: Option<&'static str>,
}

/// The texts a release is built with for a network, as the files of its data directory hold them.
#[derive(Debug, Clone, Copy)]
struct Data {
    network: &'static str,
    milestones: &'static str,
    checkpoint: Option<&'static str>,
    peers: Option<&'static str>,
}

/// The files of `networks/testnet/`, when the build found them there.
#[cfg(embedded_testnet)]
const SHIPPED_TESTNET: Option<Data> = Some(Data {
    network: include_str!("../../networks/testnet/network.json"),
    milestones: include_str!("../../networks/testnet/milestones.json"),
    checkpoint: SHIPPED_TESTNET_CHECKPOINT,
    peers: SHIPPED_TESTNET_PEERS,
});
#[cfg(not(embedded_testnet))]
const SHIPPED_TESTNET: Option<Data> = None;

#[cfg(embedded_testnet_checkpoint)]
#[cfg(embedded_testnet)]
const SHIPPED_TESTNET_CHECKPOINT: Option<&str> =
    Some(include_str!("../../networks/testnet/checkpoint.json"));
#[cfg(not(embedded_testnet_checkpoint))]
#[cfg(embedded_testnet)]
const SHIPPED_TESTNET_CHECKPOINT: Option<&str> = None;

#[cfg(embedded_testnet_peers)]
#[cfg(embedded_testnet)]
const SHIPPED_TESTNET_PEERS: Option<&str> = Some(include_str!("../../networks/testnet/peers.json"));
#[cfg(not(embedded_testnet_peers))]
#[cfg(embedded_testnet)]
const SHIPPED_TESTNET_PEERS: Option<&str> = None;

/// What the build made of the public test network's data: nothing without it, the network or why
/// the data is refused.
type Built = Option<&'static Result<EmbeddedNetwork, String>>;

/// The public test network as this build carries it, read once.
fn shipped_testnet() -> Built {
    static BUILT: OnceLock<Option<Result<EmbeddedNetwork, String>>> = OnceLock::new();
    BUILT
        .get_or_init(|| SHIPPED_TESTNET.as_ref().map(|data| build("testnet", data)))
        .as_ref()
}

/// The network `name` from its `data`: the strict reading of the four files (the genesis block and
/// the exceptions standing in as empty objects, since the directory holds them), the name the
/// network file gives, the genesis hash it pins, and the checkpoint and the seeds when there.
fn build(name: &'static str, data: &Data) -> Result<EmbeddedNetwork, String> {
    let texts = CryptoTexts {
        network: Some(data.network.to_owned()),
        milestones: Some(data.milestones.to_owned()),
        genesis: Some("{}".to_owned()),
        exceptions: Some("{}".to_owned()),
    };
    let files = crypto::parse(&texts).map_err(|error| error.to_string())?;
    if files.network.name != name {
        return Err(format!(
            "network.json names the network {}, not {name}",
            files.network.name
        ));
    }
    let genesis_hash = files
        .network
        .genesis_hash
        .ok_or("network.json has no genesisHash")?;
    crypto::parse_checkpoint(data.checkpoint).map_err(|error| error.to_string())?;
    if let Some(text) = data.peers {
        peers::parse(text).map_err(|error| error.to_string())?;
    }
    Ok(EmbeddedNetwork {
        name,
        network: data.network,
        milestones: data.milestones,
        genesis_hash,
        checkpoint: data.checkpoint,
        peers: data.peers,
    })
}

/// Where a network's crypto files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A development network: every file is read from the configuration directory.
    Directory,
    /// An embedded network: the release's texts, with the directory's genesis block and exceptions.
    Embedded(&'static EmbeddedNetwork),
}

/// A network that cannot be started on.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EmbeddedError {
    /// The network is the public test network or mainnet and this release holds no genesis for it.
    #[error("this release carries no genesis for {network}: that network has not started")]
    NoGenesis {
        /// The network's name.
        network: String,
    },
    /// The directory holds a file that is not the release's.
    #[error(
        "{file} in the configuration directory differs from the one built into this release for {network}: remove it, or use the release that matches"
    )]
    Differs {
        /// The network's name.
        network: String,
        /// The file.
        file: &'static str,
    },
    /// The directory holds a file the release carries none of for an embedded network.
    #[error(
        "{file} in the configuration directory is not part of this release for {network}: remove it, or use the release that carries it"
    )]
    Unexpected {
        /// The network's name.
        network: String,
        /// The file.
        file: &'static str,
    },
    /// The release's data for the network cannot be read: the release is broken.
    #[error("the genesis data built into this release for {network} is not valid: {detail}")]
    Malformed {
        /// The network's name.
        network: String,
        /// What is wrong.
        detail: String,
    },
    /// The name is neither a development network nor an embedded one.
    #[error(
        "{network} is not a network this release starts on: use a name beginning with devnet, or testnet or mainnet"
    )]
    Unknown {
        /// The network's name.
        network: String,
    },
}

/// The network called `name` that this build carries, if it carries one.
pub fn embedded(name: &str) -> Option<&'static EmbeddedNetwork> {
    find(name, shipped_testnet()).ok().flatten()
}

/// [`embedded`] over the build's `testnet`, refusing data that cannot be read.
fn find(name: &str, testnet: Built) -> Result<Option<&'static EmbeddedNetwork>, EmbeddedError> {
    #[cfg(any(test, feature = "difftest"))]
    if name == TEST_PROFILE {
        return Ok(Some(&test_profile::NETWORK));
    }
    match (name, testnet) {
        ("testnet", Some(Ok(network))) => Ok(Some(network)),
        ("testnet", Some(Err(detail))) => Err(EmbeddedError::Malformed {
            network: name.to_owned(),
            detail: detail.clone(),
        }),
        _ => Ok(None),
    }
}

/// Where the files of the network `name` come from.
pub fn source(name: &str) -> Result<Source, EmbeddedError> {
    source_from(name, shipped_testnet())
}

fn source_from(name: &str, testnet: Built) -> Result<Source, EmbeddedError> {
    if let Some(network) = find(name, testnet)? {
        return Ok(Source::Embedded(network));
    }
    if EMBEDDED_NAMES.contains(&name) {
        return Err(EmbeddedError::NoGenesis {
            network: name.to_owned(),
        });
    }
    if is_devnet_network(name) {
        return Ok(Source::Directory);
    }
    Err(EmbeddedError::Unknown {
        network: name.to_owned(),
    })
}

/// The four crypto files of the network `name`, given the texts `directory` holds: a development
/// network's are the directory's; an embedded network's `network.json` and `milestones.json` are
/// the release's, and the directory's, when it has them, must equal them byte for byte.
pub fn resolve(name: &str, directory: &CryptoTexts) -> Result<CryptoTexts, EmbeddedError> {
    resolve_from(name, directory, shipped_testnet())
}

fn resolve_from(
    name: &str,
    directory: &CryptoTexts,
    testnet: Built,
) -> Result<CryptoTexts, EmbeddedError> {
    let Source::Embedded(network) = source_from(name, testnet)? else {
        return Ok(directory.clone());
    };
    let same = |file: &'static str, held: &Option<String>, built_in: &str| match held {
        Some(text) if text != built_in => Err(EmbeddedError::Differs {
            network: name.to_owned(),
            file,
        }),
        _ => Ok(built_in.to_owned()),
    };
    Ok(CryptoTexts {
        network: Some(same("network.json", &directory.network, network.network)?),
        milestones: Some(same(
            "milestones.json",
            &directory.milestones,
            network.milestones,
        )?),
        genesis: directory.genesis.clone(),
        exceptions: directory.exceptions.clone(),
    })
}

/// The text of the release checkpoint of the network `name`, given the text of `checkpoint.json`
/// the directory holds: a development network's is the directory's; an embedded network's is the
/// release's, and a directory copy must equal it byte for byte, or must not be there when the
/// release carries none.
pub fn resolve_checkpoint(
    name: &str,
    directory: Option<&str>,
) -> Result<Option<String>, EmbeddedError> {
    resolve_checkpoint_from(name, directory, shipped_testnet())
}

fn resolve_checkpoint_from(
    name: &str,
    directory: Option<&str>,
    testnet: Built,
) -> Result<Option<String>, EmbeddedError> {
    match source_from(name, testnet)? {
        Source::Directory => Ok(directory.map(str::to_owned)),
        Source::Embedded(network) => embedded_checkpoint(network, directory),
    }
}

/// [`resolve_checkpoint`] for the embedded `network`.
fn embedded_checkpoint(
    network: &EmbeddedNetwork,
    directory: Option<&str>,
) -> Result<Option<String>, EmbeddedError> {
    let file = heartwood_crypto::managers::CHECKPOINT_FILE;
    match (network.checkpoint, directory) {
        (Some(built_in), Some(held)) if held != built_in => Err(EmbeddedError::Differs {
            network: network.name.to_owned(),
            file,
        }),
        (None, Some(_)) => Err(EmbeddedError::Unexpected {
            network: network.name.to_owned(),
            file,
        }),
        (built_in, _) => Ok(built_in.map(str::to_owned)),
    }
}

/// The test profile: a development-shaped network of one seat, embedded as a release embeds a
/// real one.
#[cfg(any(test, feature = "difftest"))]
mod test_profile {
    use super::EmbeddedNetwork;

    /// The pinned genesis hash of the profile (also the `genesisHash` of its `network.json`).
    pub const HASH: [u8; 32] = [0x5a; 32];

    pub static NETWORK: EmbeddedNetwork = EmbeddedNetwork {
        name: super::TEST_PROFILE,
        network: concat!(
            r#"{"name":"embedded-test","chainId":27668,"hrp":"tice","#,
            r#""genesisHash":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","#,
            r#""epoch":"2026-01-01T00:00:00Z","token":{"symbol":"ROOT","decimals":18},"#,
            r#""slip44":1,"ports":{"p2p":27668,"api":27669,"indexer":27670}}"#
        ),
        milestones: concat!(
            r#"{"milestones":[{"height":1,"block.headerVersions":[1],"transaction.formats":[1],"#,
            r#""activeValidators":1,"blockTime":8,"#,
            r#""reward.tiers":["1800000000000000000","1900000000000000000","2000000000000000000","#,
            r#""2100000000000000000","2200000000000000000"],"reward.secondary":"1800000000000000000","#,
            r#""feeBasisPoints":9000,"dynamicFees.minFee":"31250000000000","#,
            r#""dynamicFees.witnessAllowance":{"ml-dsa-65":3000},"#,
            r#""dynamicFees.addonBytes":{"transfer":85,"secondKeyRegister":99,"keyRotate":99,"#,
            r#""multiSignature":16,"vote":98,"validatorUpdate":0,"validatorRegistration":8000000,"#,
            r#""nameRegister":4000000,"nameClaim":4000000,"shareDeclare":800000},"#,
            r#""burn.minimumAmount":"20000000000000000","validator.revokeDelay":106,"#,
            r#""vote":{"minEntries":0,"maxEntries":53,"maxBasisPointsPerValidator":500,"maxContentBytes":1280},"#,
            r#""voteWeight.supplyThresholdBasisPoints":500,"names.listVersion":1,"#,
            r#""block.maxTransactions":150,"block.maxPayload":4194304,"block.maxTransactionBytes":32768,"#,
            r#""multisig.maxKeys":5,"p2p.minimumVersions":[">=0.1.0"],"protocolVersion":1}]}"#
        ),
        genesis_hash: HASH,
        checkpoint: Some(concat!(
            r#"{"height":2,"#,
            r#""blockId":"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b","#,
            r#""finalizedHeight":40}"#
        )),
        peers: Some(
            r#"{"list":[{"ip":"203.0.113.20","port":27668,"nodeId":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}]}"#,
        ),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::crypto;

    /// The directory's texts of a network that holds the genesis block only.
    fn genesis_only() -> CryptoTexts {
        CryptoTexts {
            genesis: Some(r#"{"height":1}"#.to_owned()),
            exceptions: Some("{}".to_owned()),
            ..CryptoTexts::default()
        }
    }

    #[cfg(not(embedded_testnet))]
    #[test]
    fn a_release_without_networks_carries_none() {
        assert_eq!(embedded("mainnet"), None);
        assert_eq!(embedded("testnet"), None);
        assert_eq!(embedded("devnet"), None);
    }

    #[cfg(not(embedded_testnet))]
    #[test]
    fn the_public_networks_refuse_to_start_until_their_genesis_exists() {
        for name in EMBEDDED_NAMES {
            let error = source(name).unwrap_err();
            assert_eq!(
                error,
                EmbeddedError::NoGenesis {
                    network: name.to_owned()
                }
            );
            assert!(error.to_string().contains("has not started"), "{error}");
            assert!(resolve(name, &CryptoTexts::default()).is_err());
        }
    }

    #[cfg(embedded_testnet)]
    #[test]
    fn the_shipped_testnet_genesis_is_embedded_while_mainnet_still_refuses() {
        assert_eq!(embedded("mainnet"), None);
        assert_eq!(embedded("devnet"), None);
        let mainnet_err = source("mainnet").unwrap_err();
        assert_eq!(
            mainnet_err,
            EmbeddedError::NoGenesis {
                network: "mainnet".to_owned()
            }
        );

        let net = embedded("testnet").expect("shipped testnet is embedded");
        assert_eq!(source("testnet"), Ok(Source::Embedded(net)));
        assert_eq!(
            heartwood_primitives::hex::encode(&net.genesis_hash),
            "355df584875be7a1f2d5c581afc3e6cb161e70fc9ea114922336139c16a9f454"
        );
        let texts = resolve("testnet", &genesis_only()).expect("testnet resolves");
        let files = crypto::parse(&texts).expect("testnet files pass strict schema");
        assert_eq!(files.network.name, "testnet");
        assert_eq!(files.network.chain_id, 17668);
        assert_eq!(files.milestones.at(1).active_validators, Some(53));
        assert_eq!(files.milestones.at(1).reward_secondary, Some(0));
        assert_eq!(
            files.milestones.at(32437).reward_secondary,
            Some(1_800_000_000_000_000_000)
        );
    }

    #[test]
    fn a_development_network_reads_its_files_from_the_directory() {
        for name in ["devnet", "devnet-lab"] {
            assert_eq!(source(name), Ok(Source::Directory));
            let texts = genesis_only();
            assert_eq!(resolve(name, &texts), Ok(texts));
        }
    }

    #[test]
    fn any_other_name_is_not_a_network_a_node_starts_on() {
        for name in ["", "main", "devnetx", "mainnet-2"] {
            let error = source(name).unwrap_err();
            assert_eq!(
                error,
                EmbeddedError::Unknown {
                    network: name.to_owned()
                }
            );
        }
    }

    #[test]
    fn the_embedded_test_profile_loads() {
        let network = embedded(TEST_PROFILE).expect("the test profile");
        assert_eq!(source(TEST_PROFILE), Ok(Source::Embedded(network)));
        let texts = resolve(TEST_PROFILE, &genesis_only()).unwrap();
        let files = crypto::parse(&texts).expect("the profile's files pass the strict schema");
        assert_eq!(files.network.name, TEST_PROFILE);
        assert_eq!(files.milestones.at(1).active_validators, Some(1));
    }

    #[test]
    fn the_profile_pins_the_genesis_hash_its_network_file_states() {
        let network = embedded(TEST_PROFILE).unwrap();
        let hex: String = network
            .genesis_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let json: serde_json::Value = serde_json::from_str(network.network).unwrap();
        assert_eq!(json["genesisHash"], hex.as_str());
        assert_eq!(json["name"], TEST_PROFILE);
    }

    #[test]
    fn an_embedded_checkpoint_and_a_differing_file_refuse_the_start() {
        let network = embedded(TEST_PROFILE).unwrap();
        let built_in = network
            .checkpoint
            .expect("the profile carries a checkpoint");
        // Without a directory copy, or with the same bytes, the release's checkpoint is read.
        for held in [None, Some(built_in)] {
            let text = resolve_checkpoint(TEST_PROFILE, held).unwrap();
            assert_eq!(text.as_deref(), Some(built_in));
            let checkpoint = crypto::parse_checkpoint(text.as_deref()).unwrap().unwrap();
            assert_eq!((checkpoint.height, checkpoint.finalized_height), (2, 40));
        }
        // Another layout of the same values is another file.
        let spaced = format!("{built_in}\n");
        let error = resolve_checkpoint(TEST_PROFILE, Some(&spaced)).unwrap_err();
        assert_eq!(
            error,
            EmbeddedError::Differs {
                network: TEST_PROFILE.to_owned(),
                file: "checkpoint.json"
            }
        );
        assert!(error.to_string().contains("checkpoint.json"), "{error}");
        // An embedded network that carries no checkpoint refuses a directory copy, and reads none
        // without one.
        let without = EmbeddedNetwork {
            checkpoint: None,
            ..*network
        };
        let error = embedded_checkpoint(&without, Some(built_in)).unwrap_err();
        assert_eq!(
            error,
            EmbeddedError::Unexpected {
                network: TEST_PROFILE.to_owned(),
                file: "checkpoint.json"
            }
        );
        assert!(
            error.to_string().contains("not part of this release"),
            "{error}"
        );
        assert_eq!(embedded_checkpoint(&without, None), Ok(None));
    }

    #[test]
    fn a_development_network_reads_its_checkpoint_from_the_directory() {
        assert_eq!(resolve_checkpoint("devnet", None), Ok(None));
        let text = r#"{"height":5,"blockId":"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b","finalizedHeight":9}"#;
        assert_eq!(
            resolve_checkpoint("devnet-lab", Some(text)),
            Ok(Some(text.to_owned()))
        );
        assert_eq!(crypto::parse_checkpoint(None), Ok(None));
        // A refusal of the reader names the file.
        let error = crypto::parse_checkpoint(Some(r#"{"height":5,"blockId":"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b","finalizedHeight":4}"#))
            .unwrap_err();
        assert!(
            error.to_string().starts_with("checkpoint.json: bad_value"),
            "{error}"
        );
        // The public networks that carry no genesis refuse before any file is read.
        assert!(resolve_checkpoint("mainnet", None).is_err());
        assert!(resolve_checkpoint("main", None).is_err());
    }

    #[test]
    fn a_directory_file_must_equal_the_built_in_one_byte_for_byte() {
        let network = embedded(TEST_PROFILE).unwrap();
        let same = CryptoTexts {
            network: Some(network.network.to_owned()),
            milestones: Some(network.milestones.to_owned()),
            ..genesis_only()
        };
        assert!(resolve(TEST_PROFILE, &same).is_ok());
        // The same JSON with another layout is another file.
        let spaced = CryptoTexts {
            network: Some(format!("{}\n", network.network)),
            ..same.clone()
        };
        assert_eq!(
            resolve(TEST_PROFILE, &spaced),
            Err(EmbeddedError::Differs {
                network: TEST_PROFILE.to_owned(),
                file: "network.json"
            })
        );
        let other = CryptoTexts {
            milestones: Some(network.milestones.replace("8", "9")),
            ..same
        };
        let error = resolve(TEST_PROFILE, &other).unwrap_err();
        assert!(error.to_string().contains("milestones.json"), "{error}");
        assert!(error.to_string().contains("embedded-test"), "{error}");
    }

    /// The throwaway data of a `testnet` that a test builds in, as a release would from the files
    /// of `networks/testnet/`.
    const FIXTURE: Data = Data {
        network: include_str!("testdata/testnet/network.json"),
        milestones: include_str!("testdata/testnet/milestones.json"),
        checkpoint: Some(include_str!("testdata/testnet/checkpoint.json")),
        peers: Some(include_str!("testdata/testnet/peers.json")),
    };

    /// What the build makes of `data` for `testnet`.
    fn built(data: &Data) -> Built {
        Some(Box::leak(Box::new(build("testnet", data))))
    }

    #[test]
    fn a_release_built_with_the_testnet_data_starts_on_it() {
        let testnet = built(&FIXTURE);
        let Ok(Source::Embedded(network)) = source_from("testnet", testnet) else {
            panic!("testnet is embedded: {:?}", source_from("testnet", testnet));
        };
        assert_eq!(network.name, "testnet");
        assert_eq!(network.genesis_hash, [0x5a; 32]);
        assert_eq!(network.network, FIXTURE.network);
        assert_eq!(network.peers, FIXTURE.peers);
        // The network, the milestones and the genesis hash are the data's; the directory supplies
        // the genesis block and the exceptions only.
        let texts = resolve_from("testnet", &genesis_only(), testnet).unwrap();
        let files = crypto::parse(&texts).expect("the data passes the strict schema");
        assert_eq!(files.network.name, "testnet");
        assert_eq!(files.milestones.at(1).active_validators, Some(1));
        let checkpoint = resolve_checkpoint_from("testnet", None, testnet).unwrap();
        assert_eq!(checkpoint.as_deref(), FIXTURE.checkpoint);
        // A copy of the files in the directory must be the data's, byte for byte.
        let same = CryptoTexts {
            network: Some(FIXTURE.network.to_owned()),
            milestones: Some(FIXTURE.milestones.to_owned()),
            ..genesis_only()
        };
        assert!(resolve_from("testnet", &same, testnet).is_ok());
        let other = CryptoTexts {
            network: Some(FIXTURE.network.replace("27668", "27670")),
            ..same
        };
        let error = resolve_from("testnet", &other, testnet).unwrap_err();
        assert_eq!(
            error,
            EmbeddedError::Differs {
                network: "testnet".to_owned(),
                file: "network.json"
            }
        );
        let error = resolve_checkpoint_from("testnet", Some("{}"), testnet).unwrap_err();
        assert!(error.to_string().contains("checkpoint.json"), "{error}");
    }

    #[test]
    fn the_testnet_data_changes_nothing_for_mainnet_a_devnet_or_another_name() {
        let testnet = built(&FIXTURE);
        let error = source_from("mainnet", testnet).unwrap_err();
        assert_eq!(
            error,
            EmbeddedError::NoGenesis {
                network: "mainnet".to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            "this release carries no genesis for mainnet: that network has not started"
        );
        assert!(resolve_from("mainnet", &genesis_only(), testnet).is_err());
        assert!(resolve_checkpoint_from("mainnet", None, testnet).is_err());
        for name in ["devnet", "devnet-lab"] {
            assert_eq!(source_from(name, testnet), Ok(Source::Directory));
            let texts = genesis_only();
            assert_eq!(resolve_from(name, &texts, testnet), Ok(texts));
            assert_eq!(resolve_checkpoint_from(name, None, testnet), Ok(None));
        }
        for name in ["", "main", "testnet-2", "devnetx"] {
            assert!(matches!(
                source_from(name, testnet),
                Err(EmbeddedError::Unknown { .. })
            ));
        }
    }

    #[test]
    fn a_build_without_the_testnet_data_refuses_testnet_with_the_message_of_a_release_without_it() {
        let error = source_from("testnet", None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "this release carries no genesis for testnet: that network has not started"
        );
        assert!(resolve_from("testnet", &genesis_only(), None).is_err());
        assert!(resolve_checkpoint_from("testnet", None, None).is_err());
    }

    #[test]
    fn data_that_cannot_be_read_stops_the_start_and_names_what_is_wrong() {
        let wrong = |data: Data, part: &str| {
            let error = source_from("testnet", built(&data)).unwrap_err();
            let text = error.to_string();
            assert!(
                matches!(error, EmbeddedError::Malformed { .. }),
                "{part}: {text}"
            );
            assert!(text.contains("testnet") && text.contains(part), "{text}");
        };
        let named = FIXTURE.network.replace(r#""testnet""#, r#""mainnet""#);
        wrong(
            Data {
                network: Box::leak(named.into_boxed_str()),
                ..FIXTURE
            },
            "mainnet",
        );
        let no_hash = r#"{"name":"testnet","chainId":27668,"hrp":"tice","epoch":"2026-01-01T00:00:00Z","token":{"symbol":"ROOT","decimals":18},"slip44":1,"ports":{"p2p":27668,"api":27669,"indexer":27670}}"#;
        wrong(
            Data {
                network: no_hash,
                ..FIXTURE
            },
            "genesisHash",
        );
        wrong(
            Data {
                milestones: "{}",
                ..FIXTURE
            },
            "milestones.json",
        );
        wrong(
            Data {
                checkpoint: Some("{}"),
                ..FIXTURE
            },
            "checkpoint.json",
        );
        wrong(
            Data {
                peers: Some(r#"{"list":[{"ip":"localhost","port":1}]}"#),
                ..FIXTURE
            },
            "peers.json",
        );
    }

    /// Whatever `networks/testnet/` holds in the tree that is built: the build's own reading of it.
    #[test]
    fn the_data_this_build_carries_for_testnet_is_valid_when_there_is_any() {
        match (SHIPPED_TESTNET, shipped_testnet()) {
            (None, built) => {
                assert!(built.is_none());
                assert_eq!(embedded("testnet"), None);
            }
            (Some(_), Some(Ok(network))) => {
                assert_eq!(embedded("testnet"), Some(network));
                assert_eq!(network.name, "testnet");
            }
            (Some(_), other) => panic!("the data of networks/testnet is refused: {other:?}"),
        }
    }
}
