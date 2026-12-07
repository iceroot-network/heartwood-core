//! The checks of S-ID-L15, the distribution genesis rehearsal: what the nodes hold after a chain
//! that began from a genesis assembled out of 53 validator requests and 10 conversion and name
//! requests. The expectation is read from the run's ceremony directory (the assembled genesis, the
//! inputs, the public member keys) and from the pool amounts of the distribution profile, which
//! are written out here a second time so that a change of the profile's constants shows.
//!
//! | kind | parameters | passes when |
//! |---|---|---|
//! | `genesis-block` | none | every node's block at height 1 has the id of the assembled genesis block |
//! | `genesis-supply` | none | the genesis block of every node issues 10^26 base units, and the ROOT counters keep `hosted = issued - burned`, nothing has migrated out, and `issued` is 10^26 plus the block rewards |
//! | `pool-authentication` | `threshold`, `members` | the six pool accounts and the two donation accounts are `multisig` on every node, with that threshold, that many members, and the member key ids of the ceremony's member keys in member order |
//! | `pool-balances` | none | every pool account holds its pool less the lines charged to it (the reserve also the participation pool's remainder), and every line's recipient holds its line, on every node |

use std::fs;
use std::path::Path;

use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::{Address, Hrp, SchemeId, hex};
use serde_json::Value;

use super::checks::{GENESIS_SUPPLY, ONE_ROOT};
use super::dist::{self, DONATIONS, Layout, MEMBERS};
use super::exec::Verdict;
use super::run::Res;
use super::scenarios::Reads;
use crate::scenario_id::format::CheckSpec;

/// The pools and their allocations in whole ROOT, as the distribution profile has them. They are
/// written here a second time, not read from the library, so that a changed constant is seen.
pub const POOL_ROOT: [(&str, u128); 7] = [
    ("security", 30_000_000),
    ("team", 20_000_000),
    ("developer", 15_000_000),
    ("participation", 10_000_000),
    ("campaigns", 10_000_000),
    ("reserve", 10_000_000),
    ("community", 5_000_000),
];

/// The pool that holds what the participation pool does not issue.
const REMAINDER_TO: &str = "reserve";

/// The pool without an account.
const NO_ACCOUNT: &str = "participation";

/// The pools lines may be charged to.
const TAKES_LINES: [&str; 3] = ["participation", "security", "developer"];

/// A line of the distribution: an issuance to a recipient charged to a pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The pool key.
    pub pool: String,
    /// The recipient's address.
    pub recipient: [u8; 32],
    /// The amount in base units.
    pub amount: u128,
}

/// An address that must hold an amount after the genesis block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What the address is: `pool/<key>` or `line/<n>/<pool>`.
    pub label: String,
    /// The address as the API writes it.
    pub address: String,
    /// The amount in base units.
    pub amount: u128,
}

/// An account converted to multisig at genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Converted {
    /// The label of the ceremony's keys: `pool/<key>` or `donation/<n>`.
    pub label: String,
    /// The address as the API writes it.
    pub address: String,
    /// The key ids of the members, in member order, as hexadecimal text.
    pub members: Vec<String>,
}

/// What the distribution genesis of a run promises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    /// The id of the assembled genesis block, 64 hexadecimal digits.
    pub genesis_id: String,
    /// The eight converted accounts.
    pub converted: Vec<Converted>,
    /// The amounts the genesis block credits.
    pub held: Vec<Held>,
}

fn whole(pool: &str) -> Option<u128> {
    POOL_ROOT
        .iter()
        .find(|(key, _)| *key == pool)
        .map(|(_, root)| *root)
}

/// What every address holds after the genesis block: each pool account its allocation less the
/// lines charged to its pool (the reserve also what the participation pool does not issue), and
/// each line's recipient its line. The total is 10^26.
pub fn holdings(accounts: &[(String, [u8; 32])], lines: &[Line], hrp: Hrp) -> Res<Vec<Held>> {
    let text = |a: &[u8; 32]| Address::from_bytes(*a).to_text(hrp);
    // The accounts are exactly the six pools that hold one, each once.
    let mut named = std::collections::BTreeSet::new();
    for (key, _) in accounts {
        if whole(key).is_none() || *key == NO_ACCOUNT || !named.insert(key.as_str()) {
            return Err(format!("the accounts name the pool {key} wrongly"));
        }
    }
    if named.len() != POOL_ROOT.len() - 1 {
        return Err(format!("{} pool accounts, wanted 6", named.len()));
    }
    let mut charged = std::collections::BTreeMap::<&str, u128>::new();
    for line in lines {
        if !TAKES_LINES.contains(&line.pool.as_str()) {
            return Err(format!("a line is charged to the pool {}", line.pool));
        }
        let total = charged.entry(line.pool.as_str()).or_insert(0);
        *total = total
            .checked_add(line.amount)
            .ok_or("the lines of a pool overflow")?;
    }
    let allocation = |pool: &str| -> Res<u128> {
        whole(pool)
            .and_then(|root| root.checked_mul(ONE_ROOT))
            .ok_or_else(|| format!("no pool {pool}"))
    };
    let remainder = allocation(NO_ACCOUNT)?
        .checked_sub(charged.get(NO_ACCOUNT).copied().unwrap_or(0))
        .ok_or("the participation pool is charged more than it holds")?;
    let mut held = Vec::new();
    for (pool, _) in POOL_ROOT {
        if pool == NO_ACCOUNT {
            continue;
        }
        let address = accounts
            .iter()
            .find(|(key, _)| key == pool)
            .map(|(_, a)| a)
            .ok_or_else(|| format!("no account for the pool {pool}"))?;
        let mut amount = allocation(pool)?
            .checked_sub(charged.get(pool).copied().unwrap_or(0))
            .ok_or_else(|| format!("the pool {pool} is charged more than it holds"))?;
        if pool == REMAINDER_TO {
            amount = amount
                .checked_add(remainder)
                .ok_or("the reserve overflows")?;
        }
        held.push(Held {
            label: format!("pool/{pool}"),
            address: text(address),
            amount,
        });
    }
    for (n, line) in lines.iter().enumerate() {
        held.push(Held {
            label: format!("line/{n}/{}", line.pool),
            address: text(&line.recipient),
            amount: line.amount,
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    if let Some(twice) = held.iter().find(|h| !seen.insert(h.address.clone())) {
        return Err(format!("{} shares its address with another", twice.label));
    }
    let total = held
        .iter()
        .try_fold(0u128, |sum, h| sum.checked_add(h.amount))
        .ok_or("the holdings overflow")?;
    if total != GENESIS_SUPPLY {
        return Err(format!(
            "the pools and lines make {total} base units, not {GENESIS_SUPPLY}"
        ));
    }
    Ok(held)
}

fn json_file(path: &Path) -> Res<Value> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn address_bytes(text: &str, what: &str) -> Res<[u8; 32]> {
    hex::decode_array::<32>(text).map_err(|e| format!("{what}: not 64 hexadecimal digits ({e:?})"))
}

fn member_key_id(layout: &Layout, label: &str, member: usize) -> Res<String> {
    let path = layout.pub_file(&format!("{label}/member/{member}"));
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = hex::decode(text.trim()).map_err(|e| format!("{}: {e:?}", path.display()))?;
    Ok(hex::encode(&KeyId::of(SchemeId::MlDsa65, &key).0))
}

impl Distribution {
    /// The promises of the ceremony in `ceremony` (the directory `GENESIS=distribution` makes for
    /// the run named `run`). The addresses the inputs name are checked against the keys the run
    /// wrote, so that an expectation never rests on a file alone.
    pub fn read(ceremony: &Path, run: &str) -> Res<Distribution> {
        let layout = Layout::new(ceremony.to_path_buf());
        let network = fs::read_to_string(layout.inputs().join("network.json"))
            .map_err(|e| format!("network.json: {e}"))?;
        let hrp = dist::hrp_of(&network)?;
        let text = |a: [u8; 32]| Address::from_bytes(a).to_text(hrp);
        let genesis = json_file(&layout.out().join("genesisBlock.json"))?;
        let genesis_id = genesis
            .get("id")
            .and_then(Value::as_str)
            .ok_or("genesisBlock.json has no id")?
            .to_ascii_lowercase();
        let file = json_file(&layout.inputs().join("distribution.json"))?;
        let mut accounts = Vec::new();
        for (key, value) in file
            .get("pools")
            .and_then(Value::as_object)
            .ok_or("distribution.json has no pools")?
        {
            let address = address_bytes(
                value.as_str().ok_or("a pool address is not text")?,
                &format!("pool {key}"),
            )?;
            if address != dist::account_address(run, &format!("pool/{key}/account")) {
                return Err(format!(
                    "distribution.json names another address for the pool {key} than the run's keys"
                ));
            }
            accounts.push((key.clone(), address));
        }
        let mut lines = Vec::new();
        for line in file
            .get("lines")
            .and_then(Value::as_array)
            .ok_or("distribution.json has no lines")?
        {
            let field = |name: &str| {
                line.get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("a line has no {name}"))
            };
            lines.push(Line {
                pool: field("pool")?.to_owned(),
                recipient: address_bytes(field("recipient")?, "a line's recipient")?,
                amount: field("amount")?
                    .parse()
                    .map_err(|_| "a line's amount is not a number".to_owned())?,
            });
        }
        let milestones = json_file(&layout.inputs().join("milestones.json"))?;
        let mut listed: Vec<String> = milestones
            .pointer("/milestones/0/donations")
            .and_then(Value::as_array)
            .ok_or("milestones.json lists no donations at height 1")?
            .iter()
            .filter_map(|d| d.get("address").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let mut converted = Vec::new();
        for label in dist::converted_labels() {
            let address = text(dist::account_address(run, &format!("{label}/account")));
            let members = (0..MEMBERS)
                .map(|m| member_key_id(&layout, &label, m))
                .collect::<Res<Vec<_>>>()?;
            converted.push(Converted {
                label,
                address,
                members,
            });
        }
        let mut donated: Vec<String> = converted
            .iter()
            .filter(|c| c.label.starts_with("donation/"))
            .map(|c| c.address.clone())
            .collect();
        listed.sort();
        donated.sort();
        if donated.len() != DONATIONS || listed != donated {
            return Err(
                "milestones.json lists other donation accounts than the run's keys".to_owned(),
            );
        }
        let held = holdings(&accounts, &lines, hrp)?;
        Ok(Distribution {
            genesis_id,
            converted,
            held,
        })
    }
}

/// The nodes the checks go over: every node of the run, all of which must answer.
fn nodes(reads: &mut dyn Reads) -> Res<Vec<u32>> {
    let mut out = Vec::new();
    for (node, tip) in reads.tips() {
        tip.map_err(|e| format!("node {node} does not answer: {e}"))?;
        out.push(node);
    }
    if out.is_empty() {
        return Err("no node answered".to_owned());
    }
    match reads.node_count() {
        Some(all) if all != out.len() => {
            Err(format!("{} of the run's {all} nodes are read", out.len()))
        }
        _ => Ok(out),
    }
}

fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

/// `genesis-block`: the block at height 1 of every node is the assembled genesis block.
pub fn genesis_block(reads: &mut dyn Reads) -> Res<Verdict> {
    let want = reads.distribution()?.genesis_id;
    let nodes = nodes(reads)?;
    for node in &nodes {
        let got = reads.block_of(*node, 1)?.id.to_ascii_lowercase();
        if got != want {
            return Ok(Verdict::fail(format!(
                "node {node} holds the genesis block {}, the assembled one is {}",
                short(&got),
                short(&want)
            )));
        }
    }
    Ok(Verdict::pass(format!(
        "{} nodes hold the assembled genesis block {}",
        nodes.len(),
        short(&want)
    )))
}

/// `genesis-supply`: the genesis block issues 10^26 base units on every node, and the counters
/// keep to the supply identity: `issued` is that plus the block rewards, and `hosted` is `issued`
/// less `burned` (nothing of ROOT migrates out).
pub fn genesis_supply(reads: &mut dyn Reads) -> Res<Verdict> {
    let nodes = nodes(reads)?;
    for node in &nodes {
        let issued = reads.genesis_issued(*node)?;
        if issued != GENESIS_SUPPLY {
            return Ok(Verdict::fail(format!(
                "the genesis block of node {node} issues {issued}, not {GENESIS_SUPPLY}"
            )));
        }
        let s = reads.supply(*node)?;
        let c = s.counters;
        let kept = c
            .issued
            .checked_sub(c.burned)
            .and_then(|left| left.checked_sub(s.migrated_out));
        if s.migrated_out != 0
            || kept != Some(c.hosted)
            || c.issued.checked_sub(GENESIS_SUPPLY) != Some(s.block_rewards)
        {
            return Ok(Verdict::fail(format!(
                "node {node}: issued {} burned {} migrated out {} hosted {}, block rewards {} \
                 (issued must be {GENESIS_SUPPLY} plus the block rewards, hosted = issued - burned)",
                c.issued, c.burned, s.migrated_out, c.hosted, s.block_rewards
            )));
        }
    }
    Ok(Verdict::pass(format!(
        "{} nodes: the genesis block issues {GENESIS_SUPPLY}, hosted = issued - burned",
        nodes.len()
    )))
}

fn count(check: &CheckSpec, key: &str) -> Res<usize> {
    check
        .params
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| format!("the check {:?} needs a number {key:?}", check.kind))
}

/// `pool-authentication`: the eight converted accounts are multisig with the ceremony's members.
pub fn pool_authentication(reads: &mut dyn Reads, check: &CheckSpec) -> Res<Verdict> {
    let (threshold, members) = (count(check, "threshold")?, count(check, "members")?);
    let accounts = reads.distribution()?.converted;
    let nodes = nodes(reads)?;
    for node in &nodes {
        for account in &accounts {
            let a = reads.authentication(*node, &account.address)?;
            let who = format!("node {node}: {} ({})", account.label, account.address);
            if a.state != "multisig" {
                return Ok(Verdict::fail(format!(
                    "{who} is in state {}, not multisig",
                    a.state
                )));
            }
            if a.threshold.map(|t| t as usize) != Some(threshold) || a.members.len() != members {
                return Ok(Verdict::fail(format!(
                    "{who} is {:?} of {}, wanted {threshold} of {members}",
                    a.threshold,
                    a.members.len()
                )));
            }
            if a.members != account.members {
                return Ok(Verdict::fail(format!(
                    "{who} has other member keys than the ceremony's"
                )));
            }
        }
    }
    Ok(Verdict::pass(format!(
        "{} accounts are {threshold} of {members} multisig with the ceremony's members on {} nodes",
        accounts.len(),
        nodes.len()
    )))
}

/// `pool-balances`: every pool account and every line's recipient holds what the genesis credits.
pub fn pool_balances(reads: &mut dyn Reads) -> Res<Verdict> {
    let held = reads.distribution()?.held;
    let nodes = nodes(reads)?;
    for node in &nodes {
        for h in &held {
            let got = reads.balance(*node, &h.address)?;
            if got != h.amount {
                return Ok(Verdict::fail(format!(
                    "node {node}: {} ({}) holds {got}, the distribution gives {}",
                    h.label, h.address, h.amount
                )));
            }
        }
    }
    Ok(Verdict::pass(format!(
        "{} pool accounts and lines hold the distribution's amounts on {} nodes",
        held.len(),
        nodes.len()
    )))
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::genesis::distribution::Pool;

    use super::*;
    use crate::live_id::api::{
        Authentication, BlockRecord, Counters, RootSupply, Tip, ValidatorRow,
    };
    use crate::live_id::dist::fake::dev_files;
    use crate::scratch::ScratchDir;

    const EPOCH: &str = "2026-11-04T10:00:00Z";
    const RUN: &str = "id-dist";

    /// A new empty directory that is removed when the value is dropped, a failing test too.
    fn scratch(name: &str) -> ScratchDir {
        ScratchDir::new(&format!("id-genesis-{name}")).unwrap()
    }

    /// A ceremony directory up to the inputs, with a genesis file that carries an id only.
    fn ceremony(name: &str) -> (std::path::PathBuf, ScratchDir) {
        let base = scratch(name);
        let root = base.path().join("ceremony");
        fs::create_dir(&root).unwrap();
        let layout = Layout::new(root.clone());
        let accounts = dist::write_keys(&layout, RUN).unwrap();
        let files = dev_files(EPOCH);
        dist::write_inputs(&layout, RUN, EPOCH, (&files[0].1, &files[1].1), &accounts).unwrap();
        fs::create_dir_all(layout.out()).unwrap();
        fs::write(
            layout.out().join("genesisBlock.json"),
            format!("{{\"id\": \"{}\"}}", "ab".repeat(32)),
        )
        .unwrap();
        (root, base)
    }

    /// The nodes of a fake chain, answering from what the ceremony promises.
    struct Fake {
        d: Distribution,
        nodes: Vec<u32>,
        /// Node whose genesis block has another id.
        other_block: Option<u32>,
        /// Account (by address) whose authentication or balance is changed on node 2.
        wrong_state: Option<String>,
        wrong_members: Option<String>,
        wrong_balance: Option<String>,
        issued: u128,
        supply: RootSupply,
        counted: Option<usize>,
        down: Option<u32>,
        no_distribution: bool,
        /// Keeps the ceremony directory until the value is dropped.
        _scratch: ScratchDir,
    }

    fn fake(name: &str) -> Fake {
        let (root, keep) = ceremony(name);
        let d = Distribution::read(&root, RUN).unwrap();
        Fake {
            d,
            nodes: vec![1, 2, 3],
            other_block: None,
            wrong_state: None,
            wrong_members: None,
            wrong_balance: None,
            issued: GENESIS_SUPPLY,
            supply: RootSupply {
                counters: Counters {
                    issued: GENESIS_SUPPLY + 5,
                    burned: 0,
                    hosted: GENESIS_SUPPLY + 5,
                },
                migrated_out: 0,
                block_rewards: 5,
            },
            counted: Some(3),
            down: None,
            no_distribution: false,
            _scratch: keep,
        }
    }

    impl Reads for Fake {
        fn tips(&mut self) -> Vec<(u32, Res<Tip>)> {
            self.nodes
                .iter()
                .map(|n| {
                    let tip = if self.down == Some(*n) {
                        Err("down".to_owned())
                    } else {
                        Ok(Tip {
                            height: 3,
                            id: "t".into(),
                            round: 1,
                            seats: 53,
                            synced: true,
                        })
                    };
                    (*n, tip)
                })
                .collect()
        }
        fn block_of(&mut self, node: u32, height: u32) -> Res<BlockRecord> {
            let id = if self.other_block == Some(node) {
                "cd".repeat(32)
            } else {
                self.d.genesis_id.clone()
            };
            Ok(BlockRecord {
                height,
                id: id.clone(),
                parent: id,
                timestamp: 0,
                producer: "p".into(),
                round: 1,
                reward: 0,
                total_fee: 0,
                burned_fees: 0,
                forger_payout: 0,
                economics_hash: String::new(),
                types: Vec::new(),
                burned_by_burns: 0,
            })
        }
        fn validators(&mut self) -> Res<Vec<ValidatorRow>> {
            Ok(Vec::new())
        }
        fn hosted(&self, _: u32) -> Vec<String> {
            Vec::new()
        }
        fn links(&mut self, _: u32, _: u32) -> Res<usize> {
            Ok(0)
        }
        fn seats(&self) -> u32 {
            53
        }
        fn distribution(&mut self) -> Res<Distribution> {
            if self.no_distribution {
                return Err("the run has no distribution genesis".to_owned());
            }
            Ok(self.d.clone())
        }
        fn authentication(&mut self, node: u32, address: &str) -> Res<Authentication> {
            let account = self
                .d
                .converted
                .iter()
                .find(|c| c.address == address)
                .ok_or("no such account")?;
            let mut a = Authentication {
                state: "multisig".into(),
                threshold: Some(2),
                members: account.members.clone(),
            };
            if node == 2 && self.wrong_state.as_deref() == Some(address) {
                a.state = "key".into();
            }
            if node == 2 && self.wrong_members.as_deref() == Some(address) {
                a.members.reverse();
            }
            Ok(a)
        }
        fn balance(&mut self, node: u32, address: &str) -> Res<u128> {
            let held = self
                .d
                .held
                .iter()
                .find(|h| h.address == address)
                .ok_or("no such address")?;
            Ok(
                if node == 2 && self.wrong_balance.as_deref() == Some(address) {
                    held.amount + 1
                } else {
                    held.amount
                },
            )
        }
        fn genesis_issued(&mut self, _: u32) -> Res<u128> {
            Ok(self.issued)
        }
        fn supply(&mut self, _: u32) -> Res<RootSupply> {
            Ok(self.supply)
        }
        fn node_count(&self) -> Option<usize> {
            self.counted
        }
    }

    fn check(json: &str) -> CheckSpec {
        let v: Value = serde_json::from_str(json).unwrap();
        CheckSpec {
            kind: v["kind"].as_str().unwrap().into(),
            params: v
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| *k != "kind")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    const AUTH: &str = r#"{"kind":"pool-authentication","threshold":2,"members":3}"#;

    #[test]
    fn the_pool_table_is_the_profiles_and_makes_ten_to_the_26() {
        for pool in Pool::ALL {
            assert_eq!(whole(pool.key()), Some(pool.whole_root()), "{}", pool.key());
        }
        assert_eq!(
            POOL_ROOT.iter().map(|(_, r)| r).sum::<u128>() * ONE_ROOT,
            GENESIS_SUPPLY
        );
        assert_eq!(REMAINDER_TO, Pool::Reserve.key());
        assert_eq!(NO_ACCOUNT, Pool::Participation.key());
    }

    #[test]
    fn the_holdings_are_the_pools_less_their_lines_with_the_remainder_in_the_reserve() {
        let accounts: Vec<(String, [u8; 32])> = dist::pool_keys()
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k.to_owned(), [u8::try_from(i + 1).unwrap(); 32]))
            .collect();
        let line = |pool: &str, n: u8, root: u128| Line {
            pool: pool.to_owned(),
            recipient: [100 + n; 32],
            amount: root * ONE_ROOT,
        };
        let lines = [
            line("participation", 0, 1_000_000),
            line("participation", 1, 2_000_000),
            line("security", 2, 25_000),
            line("developer", 3, 10_000),
        ];
        let held = holdings(&accounts, &lines, Hrp::Tice).unwrap();
        let by = |label: &str| held.iter().find(|h| h.label == label).unwrap().amount / ONE_ROOT;
        assert_eq!(by("pool/security"), 30_000_000 - 25_000);
        assert_eq!(by("pool/team"), 20_000_000);
        assert_eq!(by("pool/developer"), 15_000_000 - 10_000);
        assert_eq!(by("pool/campaigns"), 10_000_000);
        assert_eq!(by("pool/reserve"), 10_000_000 + 7_000_000);
        assert_eq!(by("pool/community"), 5_000_000);
        assert_eq!(by("line/0/participation"), 1_000_000);
        assert_eq!(held.len(), 6 + 4);
        assert_eq!(held.iter().map(|h| h.amount).sum::<u128>(), GENESIS_SUPPLY);
    }

    #[test]
    fn lines_to_a_pool_that_takes_none_and_a_wrong_set_of_accounts_are_errors() {
        let accounts: Vec<(String, [u8; 32])> = dist::pool_keys()
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k.to_owned(), [u8::try_from(i + 1).unwrap(); 32]))
            .collect();
        let to = |pool: &str| Line {
            pool: pool.to_owned(),
            recipient: [200; 32],
            amount: 1,
        };
        for pool in ["team", "reserve", "campaigns", "community"] {
            assert!(
                holdings(&accounts, &[to(pool)], Hrp::Tice).is_err(),
                "{pool}"
            );
        }
        for pool in ["participation", "security", "developer"] {
            assert!(
                holdings(&accounts, &[to(pool)], Hrp::Tice).is_ok(),
                "{pool}"
            );
        }
        let mut with_participation = accounts.clone();
        with_participation.push(("participation".to_owned(), [50; 32]));
        assert!(holdings(&with_participation, &[], Hrp::Tice).is_err());
        let mut twice = accounts.clone();
        twice.push(accounts[0].clone());
        assert!(holdings(&twice, &[], Hrp::Tice).is_err());
        let mut unknown = accounts.clone();
        unknown[0].0 = "elsewhere".to_owned();
        assert!(holdings(&unknown, &[], Hrp::Tice).is_err());
    }

    #[test]
    fn a_pool_charged_more_than_it_holds_or_a_missing_account_or_a_shared_address_is_an_error() {
        let accounts: Vec<(String, [u8; 32])> = dist::pool_keys()
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k.to_owned(), [u8::try_from(i + 1).unwrap(); 32]))
            .collect();
        let big = Line {
            pool: "security".into(),
            recipient: [200; 32],
            amount: 30_000_001 * ONE_ROOT,
        };
        assert!(holdings(&accounts, &[big], Hrp::Tice).is_err());
        assert!(holdings(&accounts[1..], &[], Hrp::Tice).is_err());
        let unknown = Line {
            pool: "elsewhere".into(),
            recipient: [200; 32],
            amount: 1,
        };
        assert!(holdings(&accounts, &[unknown], Hrp::Tice).is_err());
        let same = Line {
            pool: "security".into(),
            recipient: [1; 32],
            amount: 1,
        };
        assert!(holdings(&accounts, &[same], Hrp::Tice).is_err());
    }

    #[test]
    fn the_promises_are_read_from_the_ceremony_directory() {
        let (root, _keep) = ceremony("read");
        let d = Distribution::read(&root, RUN).unwrap();
        assert_eq!(d.genesis_id, "ab".repeat(32));
        assert_eq!(d.converted.len(), 8);
        assert!(d.converted.iter().all(|c| c.members.len() == 3));
        assert_eq!(d.held.len(), 6 + 4);
        assert_eq!(
            d.held.iter().map(|h| h.amount).sum::<u128>(),
            GENESIS_SUPPLY
        );
        let ids: std::collections::BTreeSet<_> =
            d.converted.iter().flat_map(|c| c.members.clone()).collect();
        assert_eq!(ids.len(), 24, "every member key is another key");
        assert!(d.converted.iter().all(|c| c.address.starts_with("tice1")));
    }

    #[test]
    fn a_ceremony_of_another_run_is_not_read_because_the_addresses_differ() {
        let (dir, _keep) = ceremony("other");
        assert!(Distribution::read(&dir, "id-other").is_err());
        assert!(Distribution::read(&dir.join("missing"), RUN).is_err());
    }

    #[test]
    fn the_genesis_block_check_compares_every_node_with_the_assembled_id() {
        let mut f = fake("block");
        let v = genesis_block(&mut f).unwrap();
        assert!(v.ok, "{}", v.detail);
        f.other_block = Some(3);
        let v = genesis_block(&mut f).unwrap();
        assert!(!v.ok && v.detail.contains("node 3"), "{}", v.detail);
        f.other_block = None;
        f.down = Some(2);
        assert!(
            genesis_block(&mut f).is_err(),
            "a node that is down is an error"
        );
    }

    #[test]
    fn the_supply_check_ties_the_counters_to_ten_to_the_26_and_the_block_rewards() {
        let mut f = fake("supply");
        let v = genesis_supply(&mut f).unwrap();
        assert!(v.ok, "{}", v.detail);
        f.issued = GENESIS_SUPPLY - 1;
        assert!(!genesis_supply(&mut f).unwrap().ok);
        f.issued = GENESIS_SUPPLY;
        // Hosted does not follow issued.
        f.supply.counters.hosted += 1;
        assert!(!genesis_supply(&mut f).unwrap().ok);
        f.supply.counters.hosted -= 1;
        // Issued ROOT that no block reward accounts for.
        f.supply.counters.issued += 1;
        f.supply.counters.hosted += 1;
        assert!(!genesis_supply(&mut f).unwrap().ok);
        f.supply.counters.issued -= 1;
        f.supply.counters.hosted -= 1;
        // Anything migrated out.
        f.supply.migrated_out = 1;
        assert!(!genesis_supply(&mut f).unwrap().ok);
    }

    #[test]
    fn the_checks_go_over_all_of_the_runs_nodes() {
        let mut f = fake("count");
        f.counted = Some(5);
        let error = genesis_block(&mut f).unwrap_err();
        assert!(error.contains("3 of the run's 5 nodes"), "{error}");
        assert!(pool_balances(&mut f).is_err());
        assert!(genesis_supply(&mut f).is_err());
        f.counted = None;
        assert!(genesis_block(&mut f).unwrap().ok);
    }

    #[test]
    fn the_authentication_check_wants_eight_two_of_three_accounts_with_the_ceremonys_members() {
        let mut f = fake("auth");
        let v = pool_authentication(&mut f, &check(AUTH)).unwrap();
        assert!(v.ok, "{}", v.detail);
        assert!(v.detail.starts_with("8 accounts"), "{}", v.detail);
        let donation = f.d.converted[7].address.clone();
        f.wrong_state = Some(donation.clone());
        let v = pool_authentication(&mut f, &check(AUTH)).unwrap();
        assert!(!v.ok && v.detail.contains("donation/1"), "{}", v.detail);
        f.wrong_state = None;
        f.wrong_members = Some(f.d.converted[0].address.clone());
        let v = pool_authentication(&mut f, &check(AUTH)).unwrap();
        assert!(!v.ok && v.detail.contains("pool/"), "{}", v.detail);
        f.wrong_members = None;
        let v = pool_authentication(
            &mut f,
            &check(r#"{"kind":"pool-authentication","threshold":3,"members":3}"#),
        )
        .unwrap();
        assert!(!v.ok);
        assert!(pool_authentication(&mut f, &check(r#"{"kind":"pool-authentication"}"#)).is_err());
    }

    #[test]
    fn the_balance_check_wants_every_pool_and_line_to_hold_its_amount_on_every_node() {
        let mut f = fake("balances");
        let v = pool_balances(&mut f).unwrap();
        assert!(v.ok, "{}", v.detail);
        assert!(v.detail.starts_with("10 pool accounts"), "{}", v.detail);
        f.wrong_balance = Some(f.d.held[5].address.clone());
        let v = pool_balances(&mut f).unwrap();
        assert!(!v.ok && v.detail.contains("node 2"), "{}", v.detail);
    }

    #[test]
    fn a_run_without_a_distribution_genesis_fails_the_checks_with_that_reason() {
        let mut f = fake("none");
        f.no_distribution = true;
        let err = genesis_block(&mut f).unwrap_err();
        assert!(err.contains("no distribution genesis"));
        assert!(pool_balances(&mut f).is_err());
    }
}
