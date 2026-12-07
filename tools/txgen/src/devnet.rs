//! The chain the generator acts on, read from the `genesis/` directory of a devnet
//! (`heartwood devnet init` writes it): `crypto/network.json` and `crypto/milestones.json` for the
//! chain's identity and its fee parameters, and `wallets.json` for the seeds of the genesis
//! accounts and the names of the genesis validators.

use std::fs;
use std::path::Path;

use heartwood_crypto::{Hrp, Milestones, Params};
use heartwood_primitives::hex;
use heartwood_primitives::{ChainIdentity, SigningContext, SigningScope};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::keys::Wallet;
use crate::{Error, Result, fail};

/// The devnet's accounts, validators and chain parameters.
pub struct Devnet {
    /// The network's name, as `network.json` writes it.
    pub name: String,
    /// What every signature is bound to: the chain id, the genesis hash and the address prefix.
    pub scope: SigningScope,
    /// The milestones in force.
    pub milestones: Milestones,
    /// The genesis accounts, in the fixture's order. The first is the source of `fund`.
    pub accounts: Vec<Wallet>,
    /// The names of the genesis validators.
    pub validators: Vec<String>,
    /// The account of each genesis validator, in the order of `validators`: the genesis block
    /// registers each validator from its own account, which is then at nonce
    /// [`GENESIS_VALIDATOR_NONCE`] and holds no ROOT.
    pub validator_accounts: Vec<Wallet>,
    /// The ROOT the genesis block issues: the sum of the genesis balances in `wallets.json`.
    pub genesis_supply: u128,
}

/// Whether `name` names a development network: exactly `devnet`, or a name that begins with
/// `devnet-`. The same rule as the kernel's (`heartwood_kernel::is_devnet_network`), which a tool
/// of this layer does not depend on; a test holds the two equal.
pub fn is_devnet_name(name: &str) -> bool {
    name == "devnet" || name.starts_with("devnet-")
}

/// The nonce of a genesis validator's account after the genesis block: the validator's own
/// registration, its first transaction.
pub const GENESIS_VALIDATOR_NONCE: u64 = 1;

/// Where node 1 keeps the milestones file it loads, under the devnet's directory.
const NODE_MILESTONES: &str = "node1/config/crypto/milestones.json";

impl Devnet {
    /// The parameters of the block at `height`.
    pub fn params(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    /// The parameters of the block at `height` when the asset release takes effect at the block
    /// `effective`, which the caller reads from the chain (a height is never compared with an
    /// entry's height here). The file's own reading puts the release at the first block of the
    /// round that follows its entry's height, as if no slot were missed; when the chain missed
    /// slots the real block is another, and the blocks between the two are judged here by the
    /// values the chain judges them by: those before the release for a block below `effective`,
    /// those of the release from it on. With no `effective` the file's reading is used.
    pub fn params_in_force(&self, height: u32, effective: Option<u32>) -> &Params {
        let release = self
            .milestones
            .all()
            .iter()
            .find(|params| params.seedbed_features().any());
        match (effective, release) {
            (Some(effective), Some(release)) => {
                let nominal = u32::try_from(release.effective_height()).unwrap_or(u32::MAX);
                if height < effective {
                    self.params(height.min(nominal.saturating_sub(1)).max(1))
                } else {
                    self.params(height.max(nominal))
                }
            }
            _ => self.params(height),
        }
    }

    /// The block at which the asset release takes effect by the file's own reading (the first
    /// block of the round after its entry's height, no slot missed), `None` for a chain that
    /// never turns a feature on.
    pub fn nominal_activation(&self) -> Option<u32> {
        let release = self
            .milestones
            .all()
            .iter()
            .find(|params| params.seedbed_features().any())?;
        u32::try_from(release.effective_height()).ok()
    }

    /// The devnet in the directory `dir` (the devnet's own directory, which holds `genesis/`).
    ///
    /// The milestones are the file the nodes load, which node 1 holds in its configuration: a
    /// milestone entry appended after `devnet init` (a release written into nodes that start
    /// later) is in it and not in the genesis directory's copy. A directory with no node tree
    /// falls back to the genesis directory's copy.
    pub fn load(dir: &Path) -> Result<Devnet> {
        let genesis = dir.join("genesis");
        let read = |name: &str| {
            let path = genesis.join(name);
            fs::read_to_string(&path).map_err(fail(&format!("reading {}", path.display())))
        };
        let network = read("crypto/network.json")?;
        let nodes_copy = dir.join(NODE_MILESTONES);
        let milestones = if nodes_copy.is_file() {
            fs::read_to_string(&nodes_copy)
                .map_err(fail(&format!("reading {}", nodes_copy.display())))?
        } else {
            read("crypto/milestones.json")?
        };
        let wallets = Zeroizing::new(read("wallets.json")?);
        Devnet::parse(&network, &milestones, &wallets)
    }

    /// The devnet of the texts of its `network.json`, `milestones.json` and `wallets.json`.
    pub fn parse(network: &str, milestones: &str, wallets: &str) -> Result<Devnet> {
        let network: Value = serde_json::from_str(network).map_err(fail("network.json"))?;
        let text = |key: &str| {
            let value = network.get(key).and_then(Value::as_str);
            value.ok_or_else(|| Error(format!("network.json has no {key}")))
        };
        let hrp = Hrp::from_text(text("hrp")?)
            .ok_or_else(|| Error("network.json: the hrp is not ice or tice".to_owned()))?;
        let chain_id = network.get("chainId").and_then(Value::as_u64);
        let chain_id = chain_id.ok_or_else(|| Error("network.json has no chainId".to_owned()))?;
        let genesis_hash = hex::decode_array::<32>(text("genesisHash")?)
            .map_err(fail("network.json: the genesis hash"))?;
        // The release's own rules for the keys of the asset release apply; a file that names none
        // loads exactly as the plain loader loads it.
        let milestones =
            Milestones::load_seedbed(milestones, hrp, chain_id).map_err(fail("milestones.json"))?;
        let wallets: Value = serde_json::from_str(wallets).map_err(fail("wallets.json"))?;
        let accounts = accounts_of(&wallets, hrp)?;
        let listed = wallets.get("validators").and_then(Value::as_array);
        let names = listed.into_iter().flatten().filter_map(|v| v.get("name"));
        let validators = names.filter_map(Value::as_str).map(str::to_owned).collect();
        let validator_accounts = validator_accounts_of(&wallets, hrp)?;
        let genesis_supply = genesis_supply_of(&wallets)?;
        Ok(Devnet {
            name: text("name")?.to_owned(),
            scope: SigningScope {
                chain: ChainIdentity {
                    chain_id,
                    genesis_hash,
                    hrp,
                },
                context: SigningContext::Chain,
            },
            milestones,
            accounts,
            validators,
            validator_accounts,
            genesis_supply,
        })
    }

    /// The address prefix.
    pub fn hrp(&self) -> Hrp {
        self.scope.chain.hrp
    }

    /// An error unless the network is a development network: the stages of the finality drills
    /// act with keys derived from a published seed, so they are made for a devnet only.
    pub fn require_devnet(&self) -> Result<()> {
        match is_devnet_name(&self.name) {
            true => Ok(()),
            false => Err(Error(format!(
                "the network is {:?}: this stage is for a development network (devnet, devnet-...) only",
                self.name
            ))),
        }
    }
}

/// The genesis accounts of `wallets.json`, each checked against its address.
fn accounts_of(wallets: &Value, hrp: Hrp) -> Result<Vec<Wallet>> {
    let listed = wallets.get("accounts").and_then(Value::as_array);
    let listed = listed.ok_or_else(|| Error("wallets.json has no accounts".to_owned()))?;
    let mut accounts = Vec::with_capacity(listed.len());
    for (position, entry) in listed.iter().enumerate() {
        let seed = entry.get("seed").and_then(Value::as_str);
        let seed = seed.ok_or_else(|| Error(format!("account {position} has no seed")))?;
        let seed = Zeroizing::new(hex::decode_array::<32>(seed).map_err(fail("a seed"))?);
        let label = entry.get("label").and_then(Value::as_str);
        let label = label.map_or_else(|| format!("account{position}"), str::to_owned);
        let wallet = Wallet::from_seed(label, *seed);
        let address = entry.get("address").and_then(Value::as_str);
        if address != Some(wallet.address.to_text(hrp).as_str()) {
            return Err(Error(format!(
                "account {position}: the seed makes {}, the file says {address:?}",
                wallet.address.to_text(hrp)
            )));
        }
        accounts.push(wallet);
    }
    Ok(accounts)
}

/// The accounts of the genesis validators of `wallets.json`, each checked against its address.
fn validator_accounts_of(wallets: &Value, hrp: Hrp) -> Result<Vec<Wallet>> {
    let listed = wallets.get("validators").and_then(Value::as_array);
    let mut accounts = Vec::new();
    for entry in listed.into_iter().flatten() {
        let name = entry.get("name").and_then(Value::as_str).unwrap_or("?");
        let seed = entry.get("accountSeed").and_then(Value::as_str);
        let seed = seed.ok_or_else(|| Error(format!("validator {name} has no accountSeed")))?;
        let seed = Zeroizing::new(hex::decode_array::<32>(seed).map_err(fail("a seed"))?);
        let wallet = Wallet::from_seed(name, *seed);
        let address = entry.get("address").and_then(Value::as_str);
        if address != Some(wallet.address.to_text(hrp).as_str()) {
            return Err(Error(format!(
                "validator {name}: the seed makes {}, the file says {address:?}",
                wallet.address.to_text(hrp)
            )));
        }
        accounts.push(wallet);
    }
    Ok(accounts)
}

/// The ROOT of the genesis block: the sum of the `genesisBalance` of every account of
/// `wallets.json` (the validators' accounts hold none, and a balance they list is counted).
fn genesis_supply_of(wallets: &Value) -> Result<u128> {
    let mut supply: u128 = 0;
    for key in ["accounts", "validators"] {
        for entry in wallets
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(text) = entry.get("genesisBalance").and_then(Value::as_str) else {
                continue;
            };
            let units: u128 = text.parse().map_err(fail("a genesis balance"))?;
            supply = supply
                .checked_add(units)
                .ok_or_else(|| Error("the genesis balances overflow".to_owned()))?;
        }
    }
    if supply == 0 {
        return Err(Error("wallets.json lists no genesis balance".to_owned()));
    }
    Ok(supply)
}
