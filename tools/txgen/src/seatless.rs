//! The seatless validators of the finality drills: two validators that register on a running
//! chain, so that they hold no seat, and a vote that ranks the second of them into the seats'
//! reach, so that the finality-gated set change has someone to seat.
//!
//! - `seatless-keys --to-node N` (offline, before the forgers start): derives the two validators'
//!   consensus keys from the seed and appends them to node N's `validators.json`, the key file
//!   its forger reads, so that the forger of that node holds the keys when the validators
//!   register.
//! - `seatless-register`: the first genesis account funds the two validators' accounts, then each
//!   registers (a name, a consensus key and a node key, each proving itself). Confirmed.
//! - `seatless-vote`: the first genesis account funds a voter, then the voter votes for the
//!   second seatless validator and for the first genesis validators. The voter holds enough ROOT
//!   that the share the second validator gets outweighs the lowest seated validator's vote
//!   weight, read from `/round/validators` (0 on a fresh chain, as the genesis block carries no
//!   vote). Confirmed.
//!
//! Every transaction is a valid, correctly signed transaction by its production builder, and
//! every stage is refused on a network that is not a development network.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use heartwood_primitives::{Address, Amount, hex};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::devnet::Devnet;
use crate::edge::{Edge, confirmed, registration};
use crate::keys::{Wallet, derived_seed};
use crate::make::{Maker, built};
use crate::plan::{FUND_ROOT, ONE_ROOT, Plan, alone, name};
use crate::stages::{first_validators, genesis_threshold, source};
use crate::{Error, Result, fail};

/// The number of seatless validators.
pub const SEATLESS: usize = 2;

/// The format of the key file `validators.json` (`heartwood-cli`'s `network generate` writes it).
pub const VALIDATORS_FORMAT: &str = "heartwood-validator-keys/1";

/// One seatless validator: its account, its keys and its name.
pub struct SeatlessValidator {
    /// The account that registers.
    pub account: Wallet,
    /// The consensus key it registers.
    pub consensus: Wallet,
    /// The seed of the consensus key, which the key file holds.
    consensus_seed: Zeroizing<[u8; 32]>,
    /// The node key it registers.
    pub node: Wallet,
    /// The name it registers.
    pub name: String,
}

/// The seatless validators and the voter of a seed.
pub struct Seatless {
    /// The two validators, in the order they are named: the second is the one the vote ranks.
    pub validators: Vec<SeatlessValidator>,
    /// The account that votes.
    pub voter: Wallet,
}

impl Seatless {
    /// The seatless validators of the seed text `seed`.
    pub fn new(seed: &str) -> Result<Seatless> {
        let validators = (0..SEATLESS as u32)
            .map(|index| {
                let consensus_seed = derived_seed(seed, "seatless-consensus", index);
                Ok(SeatlessValidator {
                    account: Wallet::derived(seed, "seatless-account", index),
                    consensus: Wallet::from_seed(
                        format!("seatless-consensus{index}"),
                        *consensus_seed,
                    ),
                    consensus_seed,
                    node: Wallet::derived(seed, "seatless-node", index),
                    name: name(seed, &format!("seatless-name{index}"), 11)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Seatless {
            validators,
            voter: Wallet::derived(seed, "seatless-voter", 0),
        })
    }

    /// The second validator: the one the vote ranks.
    fn second(&self) -> Result<&SeatlessValidator> {
        self.validators
            .get(1)
            .ok_or_else(|| Error("the seatless validators are two".to_owned()))
    }
}

/// The key file of node `node` in the devnet at `dir`: `node<N>/config/validators.json`.
pub fn keys_path(dir: &Path, node: u8) -> PathBuf {
    dir.join(format!("node{node}"))
        .join("config")
        .join("validators.json")
}

/// The key file's entry of a seatless validator, as `network generate` writes one.
fn entry(validator: &SeatlessValidator, devnet: &Devnet) -> Value {
    json!({
        "address": validator.account.address.to_text(devnet.hrp()),
        "consensus": {
            "seed": hex::encode(&*validator.consensus_seed),
            "keyId": hex::encode(&validator.consensus.public.key_id().0),
        },
    })
}

/// Append the seatless validators' consensus keys to the key file at `path` and return how many
/// were added. A validator the file already lists (by its account) is left as it is, so the call
/// can be repeated. The file is read whole, checked for its format, and replaced whole by a file
/// of mode 0600 made beside it.
pub fn append_keys(path: &Path, seatless: &Seatless, devnet: &Devnet) -> Result<usize> {
    devnet.require_devnet()?;
    let what = format!("the key file {}", path.display());
    let text = Zeroizing::new(fs::read_to_string(path).map_err(fail(&what))?);
    let mut document: Value = serde_json::from_str(&text).map_err(fail(&what))?;
    if document.get("format").and_then(Value::as_str) != Some(VALIDATORS_FORMAT) {
        return Err(Error(format!(
            "{what} is not of the format {VALIDATORS_FORMAT}"
        )));
    }
    let list = document
        .get_mut("validators")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| Error(format!("{what} has no validators")))?;
    let mut added = 0;
    for validator in &seatless.validators {
        let address = validator.account.address.to_text(devnet.hrp());
        let known = list
            .iter()
            .any(|held| held.get("address").and_then(Value::as_str) == Some(address.as_str()));
        if !known {
            list.push(entry(validator, devnet));
            added += 1;
        }
    }
    if added > 0 {
        replace_private(path, &document, &what)?;
    }
    Ok(added)
}

/// Write `document` to a file of mode 0600 beside `path` and rename it over `path`.
fn replace_private(path: &Path, document: &Value, what: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut text = Zeroizing::new(serde_json::to_string_pretty(document).map_err(fail(what))?);
    text.push('\n');
    let beside = path.with_extension("json.new");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&beside)
        .map_err(fail(what))?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(error) = written {
        let _ = fs::remove_file(&beside);
        return Err(Error(format!("{what}: {error}")));
    }
    fs::rename(&beside, path).map_err(fail(what))
}

/// `seatless-register`: the first genesis account pays the two validators' accounts, then each
/// registers. `source_nonce` is the pool nonce of the first genesis account.
pub fn register(dev: &Devnet, seatless: &Seatless, tip: u32, source_nonce: u64) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let from = source(dev)?;
    plan.nonces.0.push((from.address, source_nonce));
    let pay: Vec<(Address, Amount)> = seatless
        .validators
        .iter()
        .map(|validator| (validator.account.address, Amount::new(FUND_ROOT)))
        .collect();
    let funding = vec![plan.transfer(from, &alone(from), &pay, None)?];
    let mut registered = Vec::new();
    for validator in &seatless.validators {
        registered.push(
            plan.item(&validator.account, &alone(&validator.account), &|b| {
                registration(b, &validator.name, &validator.consensus, &validator.node)
            })?,
        );
    }
    Ok(Edge {
        name: "seatless-register",
        assumes: Vec::new(),
        phases: vec![
            confirmed("seatless-fund", funding),
            confirmed("seatless-register", registered),
        ],
    })
}

/// The basis points of each entry of a vote of `count` entries that gives the first entry
/// `cap` and spreads the rest evenly over the others (each at most `cap`): the entries sum to
/// 10,000.
fn points(count: usize, cap: u16) -> Result<Vec<u16>> {
    let others = u32::try_from(count.saturating_sub(1)).unwrap_or(0);
    if others == 0 {
        return Err(Error(
            "a vote that names the seatless validator needs another entry".to_owned(),
        ));
    }
    let rest = 10_000_u32.saturating_sub(u32::from(cap));
    let (each, extra) = (rest / others, rest % others);
    let widest = each + u32::from(extra > 0);
    if each == 0 || widest > u32::from(cap) {
        return Err(Error(format!(
            "no vote of {count} entries of at most {cap} basis points gives one validator {cap} and sums to 10,000"
        )));
    }
    let mut points = vec![cap];
    for at in 0..others {
        let share = each + u32::from(at < extra);
        points.push(u16::try_from(share).map_err(fail("a share"))?);
    }
    Ok(points)
}

/// What the voter holds above the weight it must give, in base units: the vote itself pays a fee
/// at the floor of its witnesses (about 0.04 ROOT), and the weight is the balance after it. One
/// ROOT is far above that and far below any weight that matters.
const FEE_MARGIN: u128 = ONE_ROOT;

/// The ROOT the voter must hold for the share of the second seatless validator to outweigh
/// `lowest`, the vote weight of the lowest seated validator, once the vote's fee is paid: the
/// share of an entry of `cap` basis points is the balance times `cap` over 10,000 (rounded down),
/// and it must be more than `lowest`. Never less than what `fund` pays a wallet.
fn voter_balance(lowest: u128, cap: u16) -> Result<u128> {
    let cap = u128::from(cap);
    let overflow = || Error("the lowest seated vote weight is too large to outweigh".to_owned());
    let needed = lowest
        .checked_add(1)
        .and_then(|n| n.checked_mul(10_000))
        .map(|product| product.div_ceil(cap))
        .and_then(|balance| balance.checked_add(FEE_MARGIN))
        .ok_or_else(overflow)?;
    Ok(needed.max(FUND_ROOT))
}

/// `seatless-vote`: the first genesis account pays the voter, then the voter votes for the
/// second seatless validator and for the first genesis validators. `lowest` is the vote weight of
/// the lowest seated validator (0 on a fresh chain); `source_nonce` the pool nonce of the first
/// genesis account.
pub fn vote(
    dev: &Devnet,
    seatless: &Seatless,
    tip: u32,
    source_nonce: u64,
    lowest: u128,
) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let limits = params
        .vote
        .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
    let (count, cap) = (
        usize::from(limits.min_entries),
        limits.max_basis_points_per_validator,
    );
    let second = seatless.second()?;
    let mut names = vec![second.name.clone()];
    names.extend(first_validators(dev, count.saturating_sub(1))?);
    let shares = points(names.len(), cap)?;
    let entries: Vec<(&str, u16)> = names
        .iter()
        .map(String::as_str)
        .zip(shares.iter().copied())
        .collect();
    let paid = voter_balance(lowest, cap)?;
    if paid > genesis_threshold(dev, height)? {
        return Err(Error(format!(
            "a voter that outweighs {lowest} holds {paid}, over the supply threshold: it would carry no weight"
        )));
    }
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let from = source(dev)?;
    plan.nonces.0.push((from.address, source_nonce));
    let voter = &seatless.voter;
    let funding = vec![plan.transfer(
        from,
        &alone(from),
        &[(voter.address, Amount::new(paid))],
        None,
    )?];
    let voted = vec![plan.item(voter, &alone(voter), &|b| built(b.builder.vote(&entries)))?];
    Ok(Edge {
        name: "seatless-vote",
        assumes: Vec::new(),
        phases: vec![
            confirmed("seatless-vote-fund", funding),
            confirmed("seatless-vote", voted),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_validator_gets_the_cap_and_the_rest_share_the_remainder() {
        let shares = points(20, 500).unwrap();
        assert_eq!(shares.len(), 20);
        assert!(shares.iter().all(|share| *share == 500));
        // 7 entries under a cap of 2,000: the second takes 2,000, six share 8,000.
        let shares = points(7, 2_000).unwrap();
        assert_eq!(shares[0], 2_000);
        assert_eq!(shares.iter().map(|s| u32::from(*s)).sum::<u32>(), 10_000);
        assert!(shares.iter().all(|share| *share <= 2_000));
        // Uneven: 4 entries under 4,000: 4,000 and three of 2,000.
        let shares = points(4, 4_000).unwrap();
        assert_eq!(shares, [4_000, 2_000, 2_000, 2_000]);
        // The remainder goes one point each to the first of the others.
        let shares = points(4, 3_999).unwrap();
        assert_eq!(shares.iter().map(|s| u32::from(*s)).sum::<u32>(), 10_000);
        assert_eq!(shares[1] - shares[3], 1);
    }

    #[test]
    fn a_vote_that_cannot_reach_ten_thousand_under_the_cap_is_not_made() {
        // 3 entries under 1,000 hold 3,000 at most.
        assert!(points(3, 1_000).is_err());
        assert!(points(1, 500).is_err());
    }

    #[test]
    fn the_voter_holds_at_least_what_makes_its_share_exceed_the_lowest_weight() {
        // A fresh chain: the lowest weight is 0, and the least a wallet is paid is enough.
        assert_eq!(voter_balance(0, 500).unwrap(), FUND_ROOT);
        // A lowest weight of 10^30: the share (balance * 500 / 10,000) must be 10^30 + 1 or more.
        let lowest = 1_000_000_000_000_000_000_000_000_000_000_u128;
        let balance = voter_balance(lowest, 500).unwrap();
        assert!((balance - FEE_MARGIN) * 500 / 10_000 > lowest);
        assert!((balance - FEE_MARGIN - 1) * 500 / 10_000 <= lowest);
        assert!(voter_balance(u128::MAX, 500).is_err());
    }

    #[test]
    fn the_seatless_validators_are_two_with_their_own_names_keys_and_accounts() {
        let seatless = Seatless::new("seed").unwrap();
        let again = Seatless::new("seed").unwrap();
        assert_eq!(seatless.validators.len(), SEATLESS);
        let [a, b] = seatless.validators.as_slice() else {
            panic!("two validators");
        };
        assert_ne!(a.account.address, b.account.address);
        assert_ne!(a.name, b.name);
        assert_ne!(a.consensus.address, b.consensus.address);
        assert_ne!(a.consensus.address, a.node.address);
        assert_eq!(a.account.address, again.validators[0].account.address);
        assert_ne!(
            a.account.address,
            Seatless::new("another").unwrap().validators[0]
                .account
                .address
        );
        let cast = crate::plan::Cast::new("seed").unwrap();
        for validator in &seatless.validators {
            assert!(cast.candidates.iter().all(|c| c.name != validator.name));
            assert!(
                cast.funded()
                    .iter()
                    .all(|w| w.address != validator.account.address)
            );
        }
    }

    #[test]
    fn the_key_file_is_under_the_node_s_config_directory() {
        assert_eq!(
            keys_path(Path::new("/run/devnet"), 5),
            Path::new("/run/devnet/node5/config/validators.json")
        );
    }
}
