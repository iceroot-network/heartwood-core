//! What a start reads of the network's files: the rules the block processor and the start judge
//! blocks by ([`NetworkRules`]), the genesis block the network pins ([`pinned_genesis`]) and the
//! validators a relay hosts ([`hosted_validators`]).

use std::path::Path;

use heartwood_blockchain::{ChainRules, PinnedGenesis};
use heartwood_cli::config_forger;
use heartwood_crypto::Milestones;
use heartwood_kernel::config::crypto::CryptoFiles;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::{Address, ChainIdentity, SigningContext, SigningScope, hex};
use heartwood_state::ApplyContext;

/// The share of accepted transaction witnesses that the second verifier checks again: one in
/// this many. The cross-check only reports; it never changes a verdict. Every accepted block
/// witness and proof is checked again (`AfterAccept`).
pub const CROSS_CHECK_EVERY: u32 = 16;

/// The cross-check policy of a node.
pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling {
        every: CROSS_CHECK_EVERY,
    },
    consensus_objects: AfterAccept,
};

/// The rules of one network as the start and the processor read them: the milestones, and the
/// signing scopes of the genesis block (the ceremony id) and of every block above it (the genesis
/// hash).
#[derive(Debug, Clone)]
pub struct NetworkRules {
    milestones: Milestones,
    genesis_scope: SigningScope,
    chain_scope: SigningScope,
    pub(crate) refresh: Vec<heartwood_blockchain::sealing::Refresh>,
}

impl NetworkRules {
    pub(crate) fn for_profile(
        files: &CryptoFiles,
        pin: &PinnedGenesis,
        token: &str,
    ) -> Result<Self, String> {
        let mut rules = Self::new(files, pin);
        rules.refresh =
            crate::commands::sealing::refresh::accepted(files, token).map_err(|e| e.to_string())?;
        Ok(rules)
    }

    /// The rules of `files` for the genesis block `pinned` pins.
    pub fn new(files: &CryptoFiles, pinned: &PinnedGenesis) -> NetworkRules {
        let chain = |genesis_hash| ChainIdentity {
            chain_id: files.network.chain_id,
            genesis_hash,
            hrp: files.network.hrp,
        };
        NetworkRules {
            milestones: files.milestones.clone(),
            refresh: Vec::new(),
            genesis_scope: SigningScope {
                chain: chain([0; 32]),
                context: SigningContext::Ceremony(pinned.ceremony_id),
            },
            chain_scope: SigningScope {
                chain: chain(pinned.genesis_hash),
                context: SigningContext::Chain,
            },
        }
    }
}

impl ChainRules for NetworkRules {
    fn history_refresh(&self) -> &[heartwood_blockchain::sealing::Refresh] {
        &self.refresh
    }

    fn history_volume(&self, path: &Path) -> Option<(u64, u64)> {
        use heartwood_cli::doctor::{seams::DoctorFs, sources::fs::HostFs};
        let stats = HostFs::new(Vec::new()).stats(path).ok()?;
        Some((stats.total_bytes, stats.available_bytes))
    }

    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// The genesis block of `files` and the pin it must satisfy: the bytes `genesisBlock.json` holds,
/// the hash `network.json` states (a development network; a release compiles in the hash of the
/// public networks) and the ceremony id. The hash the two files state must be one hash, and the id
/// of the file must be the one `network.json` pins.
pub fn pinned_genesis(files: &CryptoFiles) -> Result<(PinnedGenesis, Vec<u8>), String> {
    let text = |name: &str| {
        files
            .genesis
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("genesisBlock.json has no {name}"))
    };
    let array = |name: &str| -> Result<[u8; 32], String> {
        hex::decode_array::<32>(text(name)?)
            .map_err(|_| format!("genesisBlock.json: {name} is not 64 hexadecimal digits"))
    };
    let bytes = hex::decode(text("block")?)
        .map_err(|_| "genesisBlock.json: block is not hexadecimal".to_owned())?;
    let (id, ceremony_id) = (array("id")?, array("ceremonyId")?);
    match files.network.genesis_hash {
        Some(hash) if hash == id => {}
        Some(_) => {
            return Err(
                "network.json pins another genesis hash than genesisBlock.json holds".into(),
            );
        }
        None => return Err("network.json pins no genesis hash: the network has no genesis".into()),
    }
    let pinned = PinnedGenesis {
        genesis_hash: id,
        ceremony_id,
    };
    Ok((pinned, bytes))
}

/// The accounts of the validators whose forgers this instance serves: those `validators.json` in
/// `config_dir` lists, as addresses of the network `hrp`. `None` when the file is not there (the
/// relay then does not know which forgers will attest to it); a file that is there and cannot be
/// read is an error.
pub fn hosted_validators(
    config_dir: &Path,
    hrp: heartwood_primitives::Hrp,
) -> Result<Option<Vec<Address>>, String> {
    let shown = match config_forger::describe(config_dir) {
        Err(heartwood_cli::config::ConfigError::Absent(_)) => return Ok(None),
        Err(error) => return Err(error.to_string()),
        Ok(shown) => shown,
    };
    let mut hosted = Vec::with_capacity(shown.len());
    for validator in &shown {
        let address = Address::parse(&validator.address, hrp)
            .map_err(|_| config_forger::not_an_address(&validator.address).to_string())?;
        if !hosted.contains(&address) {
            hosted.push(address);
        }
    }
    Ok(Some(hosted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{Scratch, genesis};
    use heartwood_blockchain::{check_pin, state_from_genesis};
    use heartwood_cli::config_forger::{ValidatorFlags, write};
    use heartwood_primitives::Hrp;
    use serde_json::json;

    /// The crypto files of the development genesis of `seats` validators.
    fn files(seats: u8) -> (CryptoFiles, crate::app::testing::Genesis) {
        let genesis = genesis(seats);
        let document = json!({
            "format": "heartwood-genesis/1",
            "id": hex::encode(genesis.block.id.as_bytes()),
            "ceremonyId": hex::encode(&genesis.ceremony_id),
            "block": hex::encode(&genesis.block.bytes),
        });
        let files = CryptoFiles {
            network: genesis.network.clone(),
            milestones: genesis.milestones.clone(),
            milestones_text: String::new(),
            genesis: document,
        };
        (files, genesis)
    }

    #[test]
    fn the_pin_of_the_files_is_the_block_the_rules_accept_and_the_state_it_makes() {
        let (files, genesis) = files(5);
        let (pinned, bytes) = pinned_genesis(&files).unwrap();
        assert_eq!(bytes, genesis.block.bytes);
        assert_eq!(&pinned.genesis_hash, genesis.block.id.as_bytes());
        let rules = NetworkRules::new(&files, &pinned);
        // The block is the pinned one, and applying it under the rules (the ceremony's scope for
        // every signature inside it) gives the state the builder's own application gave.
        assert_eq!(
            check_pin(&rules, &pinned, &bytes).unwrap(),
            genesis.block.id
        );
        let made = state_from_genesis(&rules, &pinned, &bytes).unwrap();
        assert_eq!(made.state, *genesis.state);
        assert_eq!(made.block, genesis.stored);
        // The contexts the processor judges blocks by: the genesis block under the ceremony, the
        // others under the chain.
        assert_eq!(rules.genesis_context().height, 1);
        assert_eq!(rules.block_context(7).height, 7);
        assert_eq!(
            rules.block_context(7).scope.chain.genesis_hash,
            pinned.genesis_hash
        );
        assert_eq!(rules.genesis_context().scope.chain.genesis_hash, [0; 32]);
    }

    #[test]
    fn a_network_that_pins_another_hash_or_none_has_no_genesis_to_start_from() {
        let (mut files, _) = files(5);
        let mut other = files.network.clone();
        other.genesis_hash = Some([7; 32]);
        files.network = other;
        let refused = pinned_genesis(&files).unwrap_err();
        assert!(refused.contains("another genesis hash"), "{refused}");
        files.network.genesis_hash = None;
        assert!(pinned_genesis(&files).unwrap_err().contains("no genesis"));
    }

    #[test]
    fn a_genesis_file_without_its_parts_is_named() {
        let (mut files, _) = files(5);
        files.genesis = json!({"id": "00"});
        let refused = pinned_genesis(&files).unwrap_err();
        assert!(refused.contains("block"), "{refused}");
    }

    #[test]
    fn the_validators_a_relay_hosts_are_those_validators_json_lists() {
        let dir = Scratch::new("hosted");
        // No file: the relay does not know whom it hosts.
        assert_eq!(hosted_validators(dir.path(), Hrp::Tice), Ok(None));
        let one = Address::from_bytes([1; 32]).to_text(Hrp::Tice);
        let two = Address::from_bytes([2; 32]).to_text(Hrp::Tice);
        let flags = |address: &String| ValidatorFlags {
            address: Some(address.clone()),
            ..ValidatorFlags::default()
        };
        write(dir.path(), &[flags(&one), flags(&two)], false).unwrap();
        let hosted = hosted_validators(dir.path(), Hrp::Tice).unwrap().unwrap();
        assert_eq!(
            hosted,
            vec![Address::from_bytes([1; 32]), Address::from_bytes([2; 32])]
        );
        // An address of another network's prefix is not this network's validator.
        assert!(hosted_validators(dir.path(), Hrp::Ice).is_err());
    }
}
