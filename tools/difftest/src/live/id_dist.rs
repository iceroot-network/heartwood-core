//! The distribution genesis of a live run (`GENESIS=distribution`): 53 validator request files
//! made the way operators make them, assembled into the genesis block, verified, and put in place
//! of the development chain `heartwood devnet init` writes.
//!
//! DRAFT: the pools, the lines and the names are the draft constants of the distribution profile;
//! the keys are made for the rehearsal and live in the run directory only. Built, not run: every
//! program goes through [`Shell`], and the parts that touch files are tested on a stand-in for the
//! node binary.
//!
//! The steps, in the order [`build`] takes them:
//!
//! 1. [`write_keys`]: the account seeds of the six pool accounts, the two donation accounts, the
//!    two team names and the 53 validators, and the member keys of the eight conversions, each
//!    from a label and the run's name (private files, mode 0600).
//! 2. [`write_inputs`]: `network.json` and `milestones.json` (the development chain's, with the
//!    ceremony's epoch and the two donation accounts of the rehearsal) and `distribution.json`.
//! 3. [`make_requests`]: `genesis ceremony`, then `genesis request` for the 8 conversions, the 2
//!    names and the 53 validators, each validator drawing its two seeds as the command does.
//! 4. [`assemble`]: `genesis assemble` twice (equal bytes) and `genesis verify`.
//! 5. [`read_chain`]: the validators in the genesis block's order, each matched to its seeds.
//! 6. [`install`]: the chain in the devnet's `genesis/` and in every node tree, the validators
//!    spread over the nodes as `devnet init` spreads the development chain (11, 11, 11, 10, 10),
//!    the node keys, the peers' node ids and the manifest.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_crypto::genesis::distribution::Profile;
use heartwood_primitives::asset::ONE_ROOT;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::keyid::node_id;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Hrp, SchemeId, hex};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::driver::{Clock, Shell};
use super::run::Res;

/// The longest one command of the ceremony may take. A request is made in well under a second and
/// an assembly in seconds even in a debug build: a command that takes minutes is stuck, and the
/// ceremony has only the seconds between `init` and the epoch.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// The least number of milliseconds that must be left to the epoch when a ceremony command begins
/// and when the chain is in place: `devnet start` waits up to 30 s for the relays' APIs before it
/// starts the forgers, so with less the forgers would start after the epoch and miss slots.
pub const EPOCH_LEAD_MS: i64 = 60_000;

/// The validators of a distribution genesis.
pub const VALIDATORS: usize = 53;

/// The donation accounts of a distribution genesis.
pub const DONATIONS: usize = 2;

/// The members of every conversion, and its threshold.
pub const MEMBERS: usize = 3;

/// The threshold of every conversion.
pub const THRESHOLD: &str = "2";

/// The team names of the rehearsal: draft test names, one with each of the two banned-word
/// exemptions the profile lifts.
pub const TEAM_NAMES: [&str; 2] = ["iceroottesta", "heartwoodtestb"];

/// The crypto files of a node, in the order the devnet manifest lists them.
pub const CRYPTO_FILES: [&str; 4] = [
    "network.json",
    "milestones.json",
    "genesisBlock.json",
    "exceptions.json",
];

/// The files `genesis assemble` writes.
const ASSEMBLED: [&str; 3] = ["genesisBlock.json", "genesis-manifest.json", "network.json"];

/// The `format` member of the distribution file.
const DISTRIBUTION_FORMAT: &str = "heartwood-genesis-distribution/2";

/// The marking of the profile until it is approved.
const DRAFT: &str = "DRAFT: not approved for a public network";

/// The lines of the draft distribution: the pool, a label for the recipient and whole ROOT. The
/// recipients are plain addresses derived from the label (no key stands behind them).
const DRAFT_LINES: [(&str, &str, u128); 4] = [
    ("participation", "participant/0", 1_000_000),
    ("participation", "participant/1", 2_000_000),
    ("security", "hunter/0", 25_000),
    ("developer", "contributor/0", 10_000),
];

/// The names the ceremony directory holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The ceremony directory, `<run>/ceremony`.
    pub root: PathBuf,
}

impl Layout {
    /// The layout under `root`.
    pub fn new(root: PathBuf) -> Layout {
        Layout { root }
    }

    /// The inputs directory `genesis assemble` and `genesis verify` read.
    pub fn inputs(&self) -> PathBuf {
        self.root.join("inputs")
    }

    /// The request files.
    pub fn requests(&self) -> PathBuf {
        self.inputs().join("requests")
    }

    /// The seed and key files of the accounts.
    pub fn keys(&self) -> PathBuf {
        self.root.join("keys")
    }

    /// The directory the validators' seed directories are in.
    pub fn seeds(&self) -> PathBuf {
        self.root.join("seeds")
    }

    /// The seed directory of validator `index` (`consensus.seed` and `node.seed`).
    pub fn seed_dir(&self, index: usize) -> PathBuf {
        self.seeds().join(format!("v{index:02}"))
    }

    /// The directory of the assembled genesis.
    pub fn out(&self) -> PathBuf {
        self.root.join("assembled")
    }

    /// The directory of the second assembly, kept for the comparison.
    pub fn again(&self) -> PathBuf {
        self.root.join("assembled-again")
    }

    /// The file name of a label's key files: the label with `/` as `_`.
    pub fn flat(label: &str) -> String {
        label.replace('/', "_")
    }

    /// The seed file of `label` in the keys directory.
    pub fn seed_file(&self, label: &str) -> PathBuf {
        self.keys().join(format!("{}.seed", Layout::flat(label)))
    }

    /// The public key file of `label` in the keys directory.
    pub fn pub_file(&self, label: &str) -> PathBuf {
        self.keys().join(format!("{}.pub", Layout::flat(label)))
    }
}

/// The name of validator `index`: `validator` and two letters, `aa` for 0 to `ca` for 52.
pub fn validator_name(index: usize) -> String {
    let letter = |n: usize| char::from(b'a' + u8::try_from(n % 26).unwrap_or(0));
    format!("validator{}{}", letter(index / 26), letter(index))
}

/// The index of the validator `name` names.
pub fn validator_index(name: &str) -> Option<usize> {
    (0..VALIDATORS).find(|i| validator_name(*i) == name)
}

/// The pools, each of which holds an account, in the order of the specification.
pub fn pool_keys() -> Vec<&'static str> {
    let pools = Profile::V2.pools.iter();
    pools.map(|(pool, _, _)| pool.key()).collect()
}

/// The labels of the eight accounts that are converted to 2-of-3: the six pools and the two
/// donation accounts.
pub fn converted_labels() -> Vec<String> {
    pool_keys()
        .into_iter()
        .map(|key| format!("pool/{key}"))
        .chain((0..DONATIONS).map(|d| format!("donation/{d}")))
        .collect()
}

/// The 32-byte seed of `label` in the run `run`: a hash of both, so that the same run has the same
/// account keys and another run has others.
fn label_seed(run: &str, label: &str) -> Zeroizing<[u8; 32]> {
    let mut preimage = b"heartwood difftest distribution rehearsal\n".to_vec();
    preimage.extend_from_slice(run.as_bytes());
    preimage.push(b'\n');
    preimage.extend_from_slice(label.as_bytes());
    Zeroizing::new(sha256(&preimage))
}

/// A plain address no key stands behind, derived from `label` and the run.
fn raw_address(run: &str, label: &str) -> [u8; 32] {
    let mut preimage = b"heartwood difftest distribution rehearsal address\n".to_vec();
    preimage.extend_from_slice(run.as_bytes());
    preimage.push(b'\n');
    preimage.extend_from_slice(label.as_bytes());
    sha256(&preimage)
}

/// The address of the account `label` of the run `run`: the account whose seed [`write_keys`]
/// writes under that label.
pub fn account_address(run: &str, label: &str) -> [u8; 32] {
    address_of(&label_seed(run, label))
}

fn address_of(seed: &[u8; 32]) -> [u8; 32] {
    let key = MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key();
    *Address::from_public_key(&key).as_bytes()
}

fn public_hex(seed: &[u8; 32]) -> String {
    let key = MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key();
    hex::encode(key.as_bytes())
}

/// The ceremony nonce of the run: a hash of the run's name and the epoch, so that no two
/// ceremonies of one network name and epoch share a nonce.
pub fn ceremony_nonce(run: &str, epoch: &str) -> String {
    let mut preimage = b"heartwood difftest distribution ceremony nonce\n".to_vec();
    preimage.extend_from_slice(run.as_bytes());
    preimage.push(b'\n');
    preimage.extend_from_slice(epoch.as_bytes());
    hex::encode(&sha256(&preimage))
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

/// Create `path` and the parents it lacks, mode 0700 on every directory made.
fn private_dir(path: &Path) -> Res<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io(path))
}

/// Write the new file `path` with mode `mode`; an existing file is never replaced.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Res<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(io(path))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io(path))
}

/// Replace `path` by `bytes` (written aside and renamed), mode `mode`.
fn replace(path: &Path, bytes: &[u8], mode: u32) -> Res<()> {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let aside = path.with_file_name(format!(".{name}.new"));
    let _ = fs::remove_file(&aside);
    write_new(&aside, bytes, mode)?;
    fs::rename(&aside, path).map_err(io(path))
}

fn seed_text(seed: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!("{}\n", hex::encode(seed)))
}

/// What [`write_keys`] made, as the inputs need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    /// The address of each pool account, by pool key.
    pub pools: Vec<(&'static str, [u8; 32])>,
    /// The two donation accounts' addresses, ascending (the order the milestones list them in).
    pub donations: Vec<[u8; 32]>,
}

/// Write the seed files and the member key files into `layout.keys()` (private; nothing is
/// replaced) and return the addresses the inputs name.
pub fn write_keys(layout: &Layout, run: &str) -> Res<Accounts> {
    private_dir(&layout.keys())?;
    let seed = |label: &str| -> Res<Zeroizing<[u8; 32]>> {
        let made = label_seed(run, label);
        write_new(&layout.seed_file(label), seed_text(&made).as_bytes(), 0o600)?;
        Ok(made)
    };
    let mut pools = Vec::new();
    for key in pool_keys() {
        let account = seed(&format!("pool/{key}/account"))?;
        pools.push((key, address_of(&account)));
    }
    let mut donations = Vec::new();
    for d in 0..DONATIONS {
        let account = seed(&format!("donation/{d}/account"))?;
        donations.push(address_of(&account));
    }
    donations.sort_unstable();
    for label in converted_labels() {
        for m in 0..MEMBERS {
            let member = format!("{label}/member/{m}");
            let made = seed(&member)?;
            write_new(
                &layout.pub_file(&member),
                public_hex(&made).as_bytes(),
                0o644,
            )?;
        }
    }
    for i in 0..TEAM_NAMES.len() {
        seed(&format!("team-name/{i}"))?;
    }
    for i in 0..VALIDATORS {
        seed(&format!("validator/{i}/account"))?;
    }
    Ok(Accounts { pools, donations })
}

fn json_text(value: &Value) -> Res<String> {
    let mut text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

fn parse(text: &str, what: &str) -> Res<Value> {
    serde_json::from_str(text).map_err(|e| format!("{what}: {e}"))
}

fn network_with_epoch(template: &str, epoch: &str) -> Res<String> {
    let mut network = parse(template, "network.json")?;
    let map = network
        .as_object_mut()
        .ok_or("network.json is not an object")?;
    map.insert("genesisHash".to_owned(), Value::Null);
    map.insert("epoch".to_owned(), json!(epoch));
    json_text(&network)
}

fn milestones_with_donations(template: &str, donations: &[[u8; 32]], hrp: Hrp) -> Res<String> {
    let mut milestones = parse(template, "milestones.json")?;
    let first = milestones
        .get_mut("milestones")
        .and_then(Value::as_array_mut)
        .and_then(|list| list.first_mut())
        .and_then(Value::as_object_mut)
        .ok_or("milestones.json has no first milestone")?;
    let listed: Vec<Value> = donations
        .iter()
        .map(|a| json!({"address": Address::from_bytes(*a).to_text(hrp), "basisPoints": 500}))
        .collect();
    first.insert("donations".to_owned(), Value::Array(listed));
    json_text(&milestones)
}

/// The text of `distribution.json`: the six pool accounts and the draft lines.
pub fn distribution_text(run: &str, accounts: &Accounts) -> Res<String> {
    let mut pools = Map::new();
    for (key, address) in &accounts.pools {
        pools.insert((*key).to_owned(), json!(hex::encode(address)));
    }
    let lines: Vec<Value> = DRAFT_LINES
        .iter()
        .map(|(pool, who, whole)| {
            json!({"pool": pool, "recipient": hex::encode(&raw_address(run, who)),
                   "amount": (whole * ONE_ROOT.units()).to_string()})
        })
        .collect();
    json_text(&json!({"format": DISTRIBUTION_FORMAT, "status": DRAFT,
                      "pools": pools, "lines": lines}))
}

/// Write the inputs directory: `network.json` and `milestones.json` from the templates (the
/// development chain's files, with the ceremony's epoch and the rehearsal's donation accounts) and
/// `distribution.json`. `ceremony.json` and the requests come after.
pub fn write_inputs(
    layout: &Layout,
    run: &str,
    epoch: &str,
    templates: (&str, &str),
    accounts: &Accounts,
) -> Res<()> {
    fs::create_dir_all(layout.requests()).map_err(io(&layout.requests()))?;
    let inputs = layout.inputs();
    let network = network_with_epoch(templates.0, epoch)?;
    let hrp = hrp_of(&network)?;
    write_new(&inputs.join("network.json"), network.as_bytes(), 0o644)?;
    let milestones = milestones_with_donations(templates.1, &accounts.donations, hrp)?;
    write_new(
        &inputs.join("milestones.json"),
        milestones.as_bytes(),
        0o644,
    )?;
    let distribution = distribution_text(run, accounts)?;
    write_new(
        &inputs.join("distribution.json"),
        distribution.as_bytes(),
        0o644,
    )
}

/// The address prefix `network.json` names; the rehearsal's is `tice`.
pub fn hrp_of(network: &str) -> Res<Hrp> {
    match parse(network, "network.json")?
        .get("hrp")
        .and_then(Value::as_str)
    {
        Some("tice") => Ok(Hrp::Tice),
        other => Err(format!(
            "network.json: the hrp is {other:?}, the rehearsal's is \"tice\""
        )),
    }
}

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// The time the ceremony has: the epoch `init` chose cannot be moved once requests are signed for
/// it, so every command begins only while [`EPOCH_LEAD_MS`] is left.
pub struct Budget<'a> {
    /// The clock that judges the time left.
    pub clock: &'a dyn Clock,
    /// The epoch, in Unix milliseconds.
    pub epoch_ms: i64,
}

impl Budget<'_> {
    /// An error when less than [`EPOCH_LEAD_MS`] is left to the epoch, saying what was next.
    pub fn check(&self, next: &str) -> Res<()> {
        let left = self.epoch_ms - self.clock.now_ms();
        if left < EPOCH_LEAD_MS {
            return Err(format!(
                "only {left} ms are left to the epoch before {next}: the chain is not started late; raise DIST_EPOCH_DELAY in id_setup.rs"
            ));
        }
        Ok(())
    }
}

/// Run `heartwood` with `args`; a failure names the command and what it wrote.
fn command<S: Shell>(
    shell: &mut S,
    heartwood: &Path,
    budget: &Budget<'_>,
    args: Vec<String>,
) -> Res<()> {
    budget.check(&format!(
        "`heartwood {}`",
        args.iter().take(2).cloned().collect::<Vec<_>>().join(" ")
    ))?;
    let out = shell.run(heartwood, &args, &[], COMMAND_TIMEOUT)?;
    if out.code == Some(0) {
        return Ok(());
    }
    Err(format!(
        "heartwood {}: exit {:?}: {} {}",
        args.join(" "),
        out.code,
        out.stderr.trim(),
        out.stdout.trim()
    ))
}

/// Run `genesis ceremony` and every `genesis request`: 8 conversions, 2 names, 53 validators.
/// Stops at the first command that fails.
pub fn make_requests<S: Shell>(
    shell: &mut S,
    heartwood: &Path,
    budget: &Budget<'_>,
    layout: &Layout,
    run: &str,
    epoch: &str,
) -> Res<()> {
    let inputs = layout.inputs();
    let (network, milestones, ceremony) = (
        path_arg(&inputs.join("network.json")),
        path_arg(&inputs.join("milestones.json")),
        path_arg(&inputs.join("ceremony.json")),
    );
    command(
        shell,
        heartwood,
        budget,
        args(&[
            "genesis",
            "ceremony",
            "--network",
            &network,
            "--out",
            &ceremony,
            "--ceremony-nonce",
            &ceremony_nonce(run, epoch),
        ]),
    )?;
    private_dir(&layout.seeds())?;
    let requests = layout.requests();
    let base = |kind: &str, account: &str, out: &Path| -> Vec<String> {
        args(&[
            "genesis",
            "request",
            "--network",
            &network,
            "--milestones",
            &milestones,
            "--ceremony",
            &ceremony,
            "--kind",
            kind,
            "--account-seed",
            account,
            "--out",
            &path_arg(out),
        ])
    };
    for label in converted_labels() {
        let out = requests.join(format!("conversion-{}.json", Layout::flat(&label)));
        let mut call = base(
            "conversion",
            &path_arg(&layout.seed_file(&format!("{label}/account"))),
            &out,
        );
        for m in 0..MEMBERS {
            call.extend(args(&[
                "--member",
                &path_arg(&layout.pub_file(&format!("{label}/member/{m}"))),
            ]));
        }
        call.extend(args(&["--threshold", THRESHOLD]));
        command(shell, heartwood, budget, call)?;
    }
    for (i, name) in TEAM_NAMES.iter().enumerate() {
        let out = requests.join(format!("name-{i}.json"));
        let mut call = base(
            "name",
            &path_arg(&layout.seed_file(&format!("team-name/{i}"))),
            &out,
        );
        call.extend(args(&["--name", name]));
        command(shell, heartwood, budget, call)?;
    }
    for i in 0..VALIDATORS {
        let out = requests.join(format!("validator-{i:02}.json"));
        let mut call = base(
            "validator",
            &path_arg(&layout.seed_file(&format!("validator/{i}/account"))),
            &out,
        );
        call.extend(args(&["--name", &validator_name(i)]));
        call.extend(args(&["--seeds-dir", &path_arg(&layout.seed_dir(i))]));
        command(shell, heartwood, budget, call)?;
    }
    Ok(())
}

/// What [`assemble`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    /// The genesis hash, 64 hexadecimal digits.
    pub genesis_hash: String,
}

fn read(path: &Path) -> Res<Vec<u8>> {
    fs::read(path).map_err(io(path))
}

/// Run `genesis assemble` twice, require the three files of both to be equal byte for byte, then
/// run `genesis verify` on the first.
pub fn assemble<S: Shell>(
    shell: &mut S,
    heartwood: &Path,
    budget: &Budget<'_>,
    layout: &Layout,
) -> Res<Assembled> {
    let inputs = path_arg(&layout.inputs());
    for out in [layout.out(), layout.again()] {
        command(
            shell,
            heartwood,
            budget,
            args(&[
                "genesis",
                "assemble",
                "--inputs",
                &inputs,
                "--out",
                &path_arg(&out),
            ]),
        )?;
    }
    for name in ASSEMBLED {
        if read(&layout.out().join(name))? != read(&layout.again().join(name))? {
            return Err(format!(
                "two assemblies of the same inputs differ in {name}"
            ));
        }
    }
    command(
        shell,
        heartwood,
        budget,
        args(&[
            "genesis",
            "verify",
            "--inputs",
            &inputs,
            "--genesis",
            &path_arg(&layout.out()),
        ]),
    )?;
    let block = parse(
        &String::from_utf8_lossy(&read(&layout.out().join("genesisBlock.json"))?),
        "genesisBlock.json",
    )?;
    let genesis_hash = block
        .get("id")
        .and_then(Value::as_str)
        .ok_or("genesisBlock.json has no id")?
        .to_owned();
    let pinned = parse(
        &String::from_utf8_lossy(&read(&layout.out().join("network.json"))?),
        "network.json",
    )?;
    if pinned.get("genesisHash").and_then(Value::as_str) != Some(genesis_hash.as_str()) {
        return Err("the assembled network.json does not pin the genesis block's id".to_owned());
    }
    Ok(Assembled { genesis_hash })
}

/// A genesis validator with the seeds its node needs. It has no `Debug` derive that would print
/// the seeds: the one below names the validator and leaves them out.
pub struct ChainValidator {
    /// The validator's name.
    pub name: String,
    /// The validator's account address, as the genesis file writes it.
    pub address: String,
    /// The consensus seed, 64 hexadecimal digits.
    pub consensus_seed: Zeroizing<String>,
    /// The node seed, 64 hexadecimal digits.
    pub node_seed: Zeroizing<String>,
    /// The node id the node seed makes, 64 hexadecimal digits.
    pub node_id: String,
    /// The key id the consensus seed makes, 64 hexadecimal digits.
    pub consensus_key_id: String,
}

impl std::fmt::Debug for ChainValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainValidator")
            .field("name", &self.name)
            .field("address", &self.address)
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// The assembled chain as the nodes read it.
#[derive(Debug)]
pub struct Chain {
    /// The genesis hash.
    pub genesis_hash: String,
    /// The four crypto files, in [`CRYPTO_FILES`] order.
    pub files: Vec<(&'static str, Vec<u8>)>,
    /// The assembled chain's `genesis-manifest.json`: a node's start checks the milestones it
    /// loads against the digest this file records.
    pub manifest: Vec<u8>,
    /// The validators in the genesis block's order.
    pub validators: Vec<ChainValidator>,
}

fn seed_from_file(path: &Path) -> Res<Zeroizing<String>> {
    let meta = fs::symlink_metadata(path).map_err(io(path))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} can be reached by others", path.display()));
    }
    let text = Zeroizing::new(fs::read_to_string(path).map_err(io(path))?);
    let seed = text.trim().to_owned();
    if hex::decode_array::<32>(&seed).is_err() {
        return Err(format!("{}: not a 32-byte seed", path.display()));
    }
    Ok(Zeroizing::new(seed))
}

fn key_of(seed: &str) -> Res<heartwood_primitives::AnyPublicKey> {
    let bytes = hex::decode_array::<32>(seed).map_err(|_| "a seed is not 32 bytes".to_owned())?;
    Ok(MlDsaSeed::from_bytes(Zeroizing::new(bytes)).public_key())
}

/// Read the assembled genesis, with `exceptions` as the fourth crypto file, and match each
/// registration of its block to the seeds the request left: a validator whose seeds do not make
/// the key ids the block registers is an error.
pub fn read_chain(layout: &Layout, assembled: &Assembled, exceptions: Vec<u8>) -> Res<Chain> {
    let out = layout.out();
    let genesis = read(&out.join("genesisBlock.json"))?;
    let block = parse(&String::from_utf8_lossy(&genesis), "genesisBlock.json")?;
    let listed: Vec<&Value> = block
        .pointer("/view/transactions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|tx| tx.get("consensusKeyId").is_some())
        .collect();
    if listed.len() != VALIDATORS {
        return Err(format!(
            "the genesis block registers {} validators, a distribution has {VALIDATORS}",
            listed.len()
        ));
    }
    let mut validators = Vec::new();
    for tx in listed {
        let text = |key: &str| {
            tx.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("a registration of the genesis block has no {key}"))
        };
        let (name, address) = (text("name")?, text("sender")?);
        let index = validator_index(&name)
            .ok_or_else(|| format!("{name:?} is not a validator of the rehearsal"))?;
        let dir = layout.seed_dir(index);
        let consensus_seed = seed_from_file(&dir.join("consensus.seed"))?;
        let node_seed = seed_from_file(&dir.join("node.seed"))?;
        let consensus_key = key_of(&consensus_seed)?;
        let node_key = key_of(&node_seed)?;
        let consensus_key_id = hex::encode(&consensus_key.key_id().0);
        if consensus_key_id != text("consensusKeyId")?
            || hex::encode(&node_key.key_id().0) != text("nodeKeyId")?
        {
            return Err(format!(
                "the seeds of {name} do not make the keys the genesis block registers"
            ));
        }
        validators.push(ChainValidator {
            node_id: hex::encode(&node_id(SchemeId::MlDsa65, node_key.as_bytes())),
            consensus_key_id,
            name,
            address,
            consensus_seed,
            node_seed,
        });
    }
    let network = read(&out.join("network.json"))?;
    let milestones = read(&layout.inputs().join("milestones.json"))?;
    let manifest = read(&out.join("genesis-manifest.json"))?;
    Ok(Chain {
        genesis_hash: assembled.genesis_hash.clone(),
        files: vec![
            (CRYPTO_FILES[0], network),
            (CRYPTO_FILES[1], milestones),
            (CRYPTO_FILES[2], genesis),
            (CRYPTO_FILES[3], exceptions),
        ],
        manifest,
        validators,
    })
}

/// The validators each of `nodes` hosts: the first `total % nodes` take one more, in the genesis
/// block's order, as `devnet init` spreads the development chain (11, 11, 11, 10, 10).
pub fn split(total: usize, nodes: usize) -> Vec<std::ops::Range<usize>> {
    let mut start = 0;
    (0..nodes)
        .map(|i| {
            let size = total / nodes.max(1) + usize::from(i < total % nodes.max(1));
            let range = start..start + size;
            start += size;
            range
        })
        .collect()
}

/// Read a JSON file.
fn read_json(path: &Path) -> Res<Value> {
    parse(
        &String::from_utf8_lossy(&read(path)?),
        &path.display().to_string(),
    )
}

/// The SHA-256 of `bytes`, in hex.
pub fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(&sha256(bytes))
}

/// Put the node id of the node at the address beside it in place of every `nodeId` in `value`
/// (the relays of a forger in `app.json`, the entries of `peers.json`), and count them. A
/// `nodeId` whose address is not a node of the devnet is an error: it would keep a node id of the
/// development chain.
fn rewrite_node_ids(value: &mut Value, by_address: &[(String, String)]) -> Res<usize> {
    let mut count = 0;
    match value {
        Value::Object(map) => {
            if map.contains_key("nodeId") {
                let address = ["address", "ip"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str))
                    .map(str::to_owned);
                let id = address
                    .as_ref()
                    .and_then(|a| by_address.iter().find(|(known, _)| known == a));
                let (_, id) = id.ok_or_else(|| {
                    format!("a nodeId beside the address {address:?} is not a node of the devnet")
                })?;
                map.insert("nodeId".to_owned(), json!(id));
                count += 1;
            }
            for child in map.values_mut() {
                count += rewrite_node_ids(child, by_address)?;
            }
        }
        Value::Array(list) => {
            for child in list.iter_mut() {
                count += rewrite_node_ids(child, by_address)?;
            }
        }
        _ => {}
    }
    Ok(count)
}

/// Put `chain` in place of the development chain `heartwood devnet init` wrote under `root`: the
/// four crypto files in `genesis/crypto` and in every node, the genesis manifest beside them (a
/// node refuses to start when its milestones differ from the digest its manifest records), each
/// node's validators and node key,
/// the node ids in `peers.json` and `app.json`, and the manifest's genesis hash, crypto hashes,
/// node ids and validator names. The epoch is the one `init` chose, which the ceremony used.
pub fn install(root: &Path, chain: &Chain) -> Res<()> {
    let manifest_path = root.join("devnet.json");
    let mut manifest = read_json(&manifest_path)?;
    let hosts = manifest
        .get("validators")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("devnet.json has no validators count")?;
    let relays = manifest.get("relays").and_then(Value::as_u64).unwrap_or(0);
    if relays != 0 {
        return Err("the distribution run has no relay-only node".to_owned());
    }
    let spread = split(chain.validators.len(), hosts);
    let nodes = manifest
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("devnet.json has no nodes")?
        .clone();
    if nodes.len() != hosts {
        return Err(format!(
            "devnet.json lists {} nodes for {hosts} validator nodes",
            nodes.len()
        ));
    }
    // The nodes are numbered 1 to `hosts` in the manifest's order; their trees are `node<k>`.
    let numbered = nodes
        .iter()
        .enumerate()
        .all(|(i, node)| node.get("node").and_then(Value::as_u64) == u64::try_from(i + 1).ok());
    if !numbered {
        return Err("the nodes of devnet.json are not numbered 1 to n in order".to_owned());
    }
    let mut ids: Vec<(String, String)> = Vec::new();
    for (node, range) in nodes.iter().zip(&spread) {
        let first = chain
            .validators
            .get(range.start)
            .ok_or("a node hosts no validator")?;
        let address = node
            .get("address")
            .and_then(Value::as_str)
            .ok_or("a node of devnet.json has no address")?;
        ids.push((address.to_owned(), first.node_id.clone()));
    }
    for (k, range) in spread.iter().enumerate() {
        let node_dir = root.join(format!("node{}", k + 1));
        let config = node_dir.join("config");
        for (name, bytes) in &chain.files {
            replace(&config.join("crypto").join(name), bytes, 0o644)?;
        }
        replace(
            &config.join("genesis-manifest.json"),
            &chain.manifest,
            0o644,
        )?;
        let hosted = chain.validators.get(range.clone()).unwrap_or_default();
        let entries: Vec<Value> = hosted
            .iter()
            .map(|v| {
                json!({"address": v.address,
                       "consensus": {"seed": v.consensus_seed.as_str(), "keyId": v.consensus_key_id}})
            })
            .collect();
        let validators = Zeroizing::new(json_text(
            &json!({"format": "heartwood-validator-keys/1", "validators": entries}),
        )?);
        replace(
            &config.join("validators.json"),
            validators.as_bytes(),
            0o600,
        )?;
        let first = hosted.first().ok_or("a node hosts no validator")?;
        let key = key_of(&first.node_seed)?;
        let node_key = Zeroizing::new(json_text(&json!({
            "format": "heartwood-node-key/1", "seed": first.node_seed.as_str(),
            "keyId": hex::encode(&key.key_id().0)}))?);
        replace(&config.join("node-key.json"), node_key.as_bytes(), 0o600)?;
        // A node lists the other nodes as peers, and its forger names the one relay it uses.
        for (file, wanted) in [("peers.json", hosts - 1), ("app.json", 1)] {
            let mut value = read_json(&config.join(file))?;
            let found = rewrite_node_ids(&mut value, &ids)?;
            if found != wanted {
                return Err(format!(
                    "node{}'s {file} names {found} node ids, {wanted} are expected",
                    k + 1
                ));
            }
            replace(&config.join(file), json_text(&value)?.as_bytes(), 0o644)?;
        }
    }
    let genesis = root.join("genesis");
    for (name, bytes) in &chain.files {
        replace(&genesis.join("crypto").join(name), bytes, 0o644)?;
    }
    replace(
        &genesis.join("genesis-manifest.json"),
        &chain.manifest,
        0o644,
    )?;
    // The development chain's keys are public and no longer the devnet's: the file that lists
    // them goes, so that nothing reads it for this chain.
    let wallets = genesis.join("wallets.json");
    if wallets.exists() {
        fs::remove_file(&wallets).map_err(io(&wallets))?;
    }
    let map = manifest
        .as_object_mut()
        .ok_or("devnet.json is not an object")?;
    map.insert("genesisHash".to_owned(), json!(chain.genesis_hash));
    let crypto: Map<String, Value> = chain
        .files
        .iter()
        .map(|(name, bytes)| ((*name).to_owned(), json!(sha_hex(bytes))))
        .collect();
    map.insert("crypto".to_owned(), Value::Object(crypto));
    let listed = map
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .ok_or("devnet.json has no nodes")?;
    for ((node, range), (_, id)) in listed.iter_mut().zip(&spread).zip(&ids) {
        let names: Vec<&str> = chain
            .validators
            .get(range.clone())
            .unwrap_or_default()
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        if let Some(fields) = node.as_object_mut() {
            fields.insert("validators".to_owned(), json!(names));
            fields.insert("nodeId".to_owned(), json!(id));
        }
    }
    replace(&manifest_path, json_text(&manifest)?.as_bytes(), 0o600)
}

/// Build the distribution genesis of `run` in `layout` from the development devnet `init` wrote
/// under `root`, and put it in place of that chain. `epoch` is the one `init` chose.
pub fn build<S: Shell>(
    shell: &mut S,
    clock: &dyn Clock,
    heartwood: &Path,
    root: &Path,
    layout: &Layout,
    run: &str,
    epoch: &str,
) -> Res<Assembled> {
    let crypto = root.join("node1").join("config").join("crypto");
    let template = |name: &str| -> Res<String> {
        let path = crypto.join(name);
        fs::read_to_string(&path).map_err(io(&path))
    };
    let templates = (template("network.json")?, template("milestones.json")?);
    let exceptions = read(&crypto.join("exceptions.json"))?;
    let parent = layout
        .root
        .parent()
        .ok_or("the ceremony directory has no parent")?;
    fs::create_dir_all(parent).map_err(io(parent))?;
    // A ceremony directory that exists is an earlier ceremony's: it is never reused.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&layout.root)
        .map_err(io(&layout.root))?;
    let budget = Budget {
        clock,
        epoch_ms: super::cmd::epoch_ms(epoch)?,
    };
    let accounts = write_keys(layout, run)?;
    write_inputs(layout, run, epoch, (&templates.0, &templates.1), &accounts)?;
    make_requests(shell, heartwood, &budget, layout, run, epoch)?;
    let assembled = assemble(shell, heartwood, &budget, layout)?;
    let chain = read_chain(layout, &assembled, exceptions)?;
    budget.check("the chain is put in place")?;
    install(root, &chain)?;
    Ok(assembled)
}

/// A stand-in for the node binary: the commands `genesis ceremony|request|assemble|verify` and
/// `devnet init|start`, writing the files the real commands write in the form they have, with
/// keys that are real (derived from seeds) and signatures and blocks that are not.
#[cfg(test)]
pub(crate) mod fake {
    use std::time::Duration;

    use super::*;
    use crate::live_id::driver::Output;

    /// The devnet tree and the genesis files, and what was asked, in order.
    pub(crate) struct FakeCli {
        /// Every command's arguments.
        pub log: Vec<Vec<String>>,
        /// The command whose joined arguments contain this text fails.
        pub fail_on: Option<String>,
        /// The second assembly writes another manifest.
        pub drift: bool,
        /// The validators requested so far: name and seeds directory.
        pub requested: Vec<(String, PathBuf)>,
        /// Assemblies made.
        pub assemblies: usize,
        /// The epoch `devnet init` chooses.
        pub epoch: String,
    }

    impl FakeCli {
        pub(crate) fn new(epoch: &str) -> FakeCli {
            FakeCli {
                log: Vec::new(),
                fail_on: None,
                drift: false,
                requested: Vec::new(),
                assemblies: 0,
                epoch: epoch.to_owned(),
            }
        }

        /// The commands whose arguments begin with `words`.
        pub(crate) fn count(&self, words: &[&str]) -> usize {
            self.log
                .iter()
                .filter(|call| call_words(call).starts_with(words))
                .count()
        }
    }

    fn call_words(call: &[String]) -> Vec<&str> {
        // `devnet --dir <root> init` is read as `devnet init`.
        let mut words: Vec<&str> = call.iter().map(String::as_str).collect();
        if words.first() == Some(&"devnet") && words.get(1) == Some(&"--dir") {
            words.drain(1..3);
        }
        words
    }

    fn flag<'a>(call: &'a [String], name: &str) -> Option<&'a str> {
        let at = call.iter().position(|a| a == name)?;
        call.get(at + 1).map(String::as_str)
    }

    pub(crate) fn seed_of(name: &str, role: &str) -> [u8; 32] {
        sha256(format!("fake {role} {name}").as_bytes())
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn ok() -> Res<Output> {
        Ok(Output {
            code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    /// The development chain's crypto files, as `devnet init` writes them.
    pub(crate) fn dev_files(epoch: &str) -> [(&'static str, String); 4] {
        [
            (
                "network.json",
                format!(
                    "{{\"name\": \"devnet\", \"chainId\": 27668, \"hrp\": \"tice\", \"genesisHash\": \"{}\", \"epoch\": \"{epoch}\"}}\n",
                    "dd".repeat(32)
                ),
            ),
            (
                "milestones.json",
                "{\"milestones\": [{\"height\": 1, \"donations\": [{\"address\": \"tice1fixture\", \"basisPoints\": 500}], \"keep\": 7}]}\n".to_owned(),
            ),
            ("genesisBlock.json", "{\"format\": \"development\"}\n".to_owned()),
            ("exceptions.json", "{}\n".to_owned()),
        ]
    }

    fn init(root: &Path, epoch: &str) {
        let files = dev_files(epoch);
        let nodes: Vec<Value> = (1..=5)
            .map(|k| {
                json!({"node": k, "address": format!("127.0.0.{}", 10 + k),
                       "forgerAddress": format!("127.0.0.{}", 10 + k),
                       "forgerHosts": [format!("127.0.0.{}:27668", 10 + k)],
                       "validators": [format!("old{k}")], "nodeId": format!("old{k}")})
            })
            .collect();
        let crypto: Map<String, Value> = files
            .iter()
            .map(|(n, t)| ((*n).to_owned(), json!(sha_hex(t.as_bytes()))))
            .collect();
        let manifest = json!({"format": 1, "network": "devnet", "seed": "id-dist",
            "addressPrefix": "127.0.0", "validators": 5, "relays": 0, "failover": [],
            "epochDelay": 240, "core": false, "epoch": epoch, "minNetworkReach": 1,
            "logLevel": "info", "genesisHash": "dd".repeat(32), "crypto": crypto,
            "nodes": nodes});
        put(&root.join("devnet.json"), &manifest.to_string());
        for (name, text) in &files {
            put(&root.join("genesis/crypto").join(name), text);
        }
        put(&root.join("genesis/wallets.json"), "{\"fixture\": true}");
        for k in 1..=5 {
            let config = root.join(format!("node{k}/config"));
            for (name, text) in &files {
                put(&config.join("crypto").join(name), text);
            }
            put(&config.join(".env"), "HEARTWOOD_LOG_LEVEL=info\n");
            let relay = json!({"address": format!("127.0.0.{}", 10 + k), "port": 27668,
                               "nodeId": format!("old{k}")});
            put(
                &config.join("app.json"),
                &json!({"core": {"plugins": []},
                    "relay": {"plugins": [{"package": "heartwood-p2p", "options": {
                        "devnet": {"addressing": "alias", "address": format!("127.0.0.{}", 10 + k)}}}]},
                    "forger": {"plugins": [{"package": "heartwood-forger",
                        "options": {"relays": [relay], "localAddress": format!("127.0.0.{}", 10 + k)}}]}})
                .to_string(),
            );
            let peers: Vec<Value> = (1..=5)
                .filter(|j| *j != k)
                .map(|j| {
                    json!({"ip": format!("127.0.0.{}", 10 + j), "port": 27668,
                                "nodeId": format!("old{j}")})
                })
                .collect();
            put(
                &config.join("peers.json"),
                &json!({"list": peers}).to_string(),
            );
            put(&config.join("validators.json"), "{\"old\": true}");
            put(&config.join("node-key.json"), "{\"old\": true}");
        }
    }

    fn block_of(requested: &[(String, PathBuf)]) -> Value {
        // The block lists the registrations in the reverse of the order they were requested in,
        // so that a reader that takes the names' order is wrong.
        let mut transactions: Vec<Value> = (0..8)
            .map(|i| json!({"index": i, "type": "MULTISIG_REGISTER", "threshold": 2, "members": 3}))
            .collect();
        for (name, _) in requested.iter().rev() {
            let id = |role: &str| {
                let seed = seed_of(name, role);
                let key = MlDsaSeed::from_bytes(Zeroizing::new(seed)).public_key();
                hex::encode(&key.key_id().0)
            };
            let sender = Address::from_bytes(sha256(format!("account {name}").as_bytes()));
            transactions.push(
                json!({"index": transactions.len(), "type": "VALIDATOR_REGISTER",
                "sender": sender.to_text(Hrp::Tice), "name": name,
                "consensusKeyId": id("consensus"), "nodeKeyId": id("node")}),
            );
        }
        json!({"format": "heartwood-genesis/1", "id": sha_hex(b"fake genesis"),
               "view": {"transactions": transactions}})
    }

    impl Shell for FakeCli {
        fn run(
            &mut self,
            _: &Path,
            args: &[String],
            _: &[(String, String)],
            _: Duration,
        ) -> Res<Output> {
            self.log.push(args.to_vec());
            if let Some(text) = &self.fail_on
                && args.join(" ").contains(text.as_str())
            {
                return Ok(Output {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: "boom".to_owned(),
                });
            }
            let words = call_words(args);
            match words.as_slice() {
                ["devnet", "init", ..] => init(Path::new(&args[2]), &self.epoch.clone()),
                ["devnet", "start", ..] => {}
                ["genesis", "ceremony", ..] => {
                    let out = Path::new(flag(args, "--out").unwrap());
                    put(
                        out,
                        &json!({"nonce": flag(args, "--ceremony-nonce")}).to_string(),
                    );
                }
                ["genesis", "request", ..] => {
                    let out = Path::new(flag(args, "--out").unwrap());
                    assert!(!out.exists(), "a request file is never replaced");
                    put(out, "{}");
                    if let Some(dir) = flag(args, "--seeds-dir") {
                        let name = flag(args, "--name").unwrap().to_owned();
                        let dir = PathBuf::from(dir);
                        std::fs::DirBuilder::new()
                            .recursive(true)
                            .mode(0o700)
                            .create(&dir)
                            .unwrap();
                        for (file, role) in [("consensus.seed", "consensus"), ("node.seed", "node")]
                        {
                            write_new(
                                &dir.join(file),
                                seed_text(&seed_of(&name, role)).as_bytes(),
                                0o600,
                            )
                            .unwrap();
                        }
                        self.requested.push((name, dir));
                    }
                }
                ["genesis", "assemble", ..] => {
                    self.assemblies += 1;
                    let out = Path::new(flag(args, "--out").unwrap());
                    let block = block_of(&self.requested);
                    let id = block["id"].as_str().unwrap().to_owned();
                    put(&out.join("genesisBlock.json"), &block.to_string());
                    let inputs = Path::new(flag(args, "--inputs").unwrap());
                    let mut network: Value = serde_json::from_str(
                        &fs::read_to_string(inputs.join("network.json")).unwrap(),
                    )
                    .unwrap();
                    network["genesisHash"] = json!(id);
                    put(&out.join("network.json"), &network.to_string());
                    let drift = self.drift && self.assemblies > 1;
                    put(
                        &out.join("genesis-manifest.json"),
                        &json!({"x": u8::from(drift)}).to_string(),
                    );
                }
                ["genesis", "verify", ..] => {}
                other => return Err(format!("the stand-in does not know {other:?}")),
            }
            ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    use super::fake::{FakeCli, dev_files, seed_of};
    use super::*;
    use crate::live_id::driver::Manifest;
    use crate::scratch::ScratchDir;

    /// A clock that says the same time at every question.
    struct Fixed(i64);

    impl Clock for Fixed {
        fn now_ms(&self) -> i64 {
            self.0
        }

        fn sleep_ms(&self, _: u64) {}
    }

    /// The time long before the epoch.
    static EARLY: Fixed = Fixed(0);

    fn budget() -> Budget<'static> {
        Budget {
            clock: &EARLY,
            epoch_ms: crate::live_id::cmd::epoch_ms(EPOCH).unwrap(),
        }
    }

    const EPOCH: &str = "2026-11-04T10:00:00Z";

    /// A new empty directory that is removed when the value is dropped, a failing test too.
    fn scratch(name: &str) -> ScratchDir {
        ScratchDir::new(&format!("id-dist-{name}")).unwrap()
    }

    fn json_of(path: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    fn templates() -> (String, String) {
        let files = dev_files(EPOCH);
        (files[0].1.clone(), files[1].1.clone())
    }

    /// A ceremony in a new directory up to the end of the requests, with the stand-in.
    fn requested(name: &str) -> (Layout, FakeCli, ScratchDir) {
        let base = scratch(name);
        let layout = Layout::new(base.path().join("ceremony"));
        fs::create_dir(&layout.root).unwrap();
        let accounts = write_keys(&layout, "id-dist").unwrap();
        let (network, milestones) = templates();
        write_inputs(
            &layout,
            "id-dist",
            EPOCH,
            (&network, &milestones),
            &accounts,
        )
        .unwrap();
        let mut cli = FakeCli::new(EPOCH);
        make_requests(
            &mut cli,
            Path::new("/bin/heartwood"),
            &budget(),
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap();
        (layout, cli, base)
    }

    #[test]
    fn the_validators_are_named_aa_to_ca_and_the_pools_and_conversions_are_the_profiles() {
        assert_eq!(validator_name(0), "validatoraa");
        assert_eq!(validator_name(25), "validatoraz");
        assert_eq!(validator_name(26), "validatorba");
        assert_eq!(validator_name(52), "validatorca");
        assert!((0..VALIDATORS).all(|i| validator_index(&validator_name(i)) == Some(i)));
        assert_eq!(validator_index("validatorcb"), None);
        assert_eq!(
            pool_keys(),
            [
                "security",
                "developer",
                "participation",
                "campaigns",
                "reserve",
                "community"
            ]
        );
        let labels = converted_labels();
        assert_eq!(labels.len(), 8);
        assert_eq!(labels[6], "donation/0");
    }

    #[test]
    fn the_validators_are_spread_over_the_nodes_as_the_development_devnet_spreads_them() {
        let sizes: Vec<usize> = split(53, 5).iter().map(ExactSizeIterator::len).collect();
        assert_eq!(sizes, [11, 11, 11, 10, 10]);
        let ranges = split(53, 5);
        assert_eq!(ranges[0].start, 0);
        assert!(ranges.windows(2).all(|w| w[0].end == w[1].start));
        assert_eq!(ranges[4].end, 53);
        assert_eq!(split(7, 3), vec![0..3, 3..5, 5..7]);
    }

    #[test]
    fn keys_come_from_the_label_and_the_run_and_are_private_files() {
        let base = scratch("keys");
        let layout = Layout::new(base.path().join("one"));
        let other = Layout::new(base.path().join("two"));
        let third = Layout::new(base.path().join("three"));
        let accounts = write_keys(&layout, "id-dist").unwrap();
        assert_eq!(write_keys(&other, "id-dist").unwrap(), accounts);
        assert_ne!(write_keys(&third, "another").unwrap(), accounts);
        assert_eq!(accounts.pools.len(), 6);
        assert!(accounts.donations[0] < accounts.donations[1]);
        let count = |ext: &str| {
            fs::read_dir(layout.keys())
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|x| x == ext)
                })
                .count()
        };
        // 6 pool and 2 donation accounts with 3 members each, 2 team names and 53 validators.
        assert_eq!(count("seed"), 6 + 2 + 8 * 3 + 2 + 53);
        assert_eq!(count("pub"), 8 * 3);
        for file in [
            layout.seed_file("validator/7/account"),
            layout.seed_file("pool/developer/member/2"),
        ] {
            assert_eq!(mode(&file), 0o600, "{}", file.display());
        }
        assert_eq!(mode(&layout.keys()), 0o700);
        assert_eq!(
            fs::read(layout.seed_file("pool/developer/account")).unwrap(),
            fs::read(other.seed_file("pool/developer/account")).unwrap()
        );
        assert_ne!(
            fs::read(layout.seed_file("pool/developer/account")).unwrap(),
            fs::read(third.seed_file("pool/developer/account")).unwrap()
        );
        // A key file of an earlier ceremony is never replaced.
        assert!(write_keys(&layout, "id-dist").is_err());
    }

    #[test]
    fn the_inputs_carry_the_ceremonys_epoch_the_rehearsals_donations_and_the_draft_lines() {
        let base = scratch("inputs");
        let layout = Layout::new(base.path().join("ceremony"));
        fs::create_dir(&layout.root).unwrap();
        let accounts = write_keys(&layout, "id-dist").unwrap();
        let (network, milestones) = templates();
        write_inputs(
            &layout,
            "id-dist",
            EPOCH,
            (&network, &milestones),
            &accounts,
        )
        .unwrap();
        let network = json_of(&layout.inputs().join("network.json"));
        assert_eq!(network["epoch"], EPOCH);
        assert!(network["genesisHash"].is_null());
        assert_eq!(network["name"], "devnet");
        let milestones = json_of(&layout.inputs().join("milestones.json"));
        let first = &milestones["milestones"][0];
        assert_eq!(first["keep"], 7, "the rest of the milestone is the chain's");
        let donations = first["donations"].as_array().unwrap();
        assert_eq!(donations.len(), 2);
        let texts: Vec<String> = accounts
            .donations
            .iter()
            .map(|a| Address::from_bytes(*a).to_text(Hrp::Tice))
            .collect();
        assert_eq!(donations[0]["address"], texts[0]);
        assert_eq!(donations[1]["address"], texts[1]);
        assert!(donations.iter().all(|d| d["basisPoints"] == 500));
        let distribution = json_of(&layout.inputs().join("distribution.json"));
        assert_eq!(distribution["format"], DISTRIBUTION_FORMAT);
        assert_eq!(DISTRIBUTION_FORMAT, Profile::V2.format);
        assert_eq!(distribution["status"], DRAFT);
        let pools = distribution["pools"].as_object().unwrap();
        assert_eq!(pools.len(), 6);
        assert!(!pools.contains_key("team"));
        for (key, address) in &accounts.pools {
            assert_eq!(pools[*key], hex::encode(address));
        }
        // The pool account is the address of the key its seed file makes.
        let seed = seed_from_file(&layout.seed_file("pool/security/account")).unwrap();
        let bytes = hex::decode_array::<32>(&seed).unwrap();
        assert_eq!(accounts.pools[0].1, address_of(&bytes));
        let lines = distribution["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["amount"], "1000000000000000000000000");
        assert!(
            lines
                .iter()
                .all(|l| l["recipient"].as_str().unwrap().len() == 64)
        );
        // The donation accounts receive no line and are not pool accounts.
        assert!(
            accounts
                .pools
                .iter()
                .all(|(_, a)| !accounts.donations.contains(a))
        );
    }

    #[test]
    fn the_requests_are_the_operators_commands_in_the_ceremonys_order() {
        let (layout, cli, _keep) = requested("flow");
        assert_eq!(cli.log.len(), 1 + 8 + 2 + 53);
        assert_eq!(cli.count(&["genesis", "ceremony"]), 1);
        assert_eq!(cli.log[0][1], "ceremony");
        assert_eq!(cli.count(&["genesis", "request"]), 63);
        let kind = |k: &str| {
            cli.log
                .iter()
                .filter(|c| c.windows(2).any(|w| w[0] == "--kind" && w[1] == k))
                .count()
        };
        assert_eq!(
            (kind("conversion"), kind("name"), kind("validator")),
            (8, 2, 53)
        );
        assert_eq!(
            cli.log[0].last().unwrap(),
            &ceremony_nonce("id-dist", EPOCH),
            "the ceremony nonce follows the run and the epoch"
        );
        assert_ne!(
            ceremony_nonce("id-dist", EPOCH),
            ceremony_nonce("id-dist", "2026-11-04T10:00:01Z")
        );
        for call in cli
            .log
            .iter()
            .filter(|c| c.contains(&"conversion".to_owned()))
        {
            assert_eq!(call.iter().filter(|a| *a == "--member").count(), 3);
            assert_eq!(flag_of(call, "--threshold"), "2");
        }
        // A request is signed under the ceremony id as it stands: no transaction nonce is given,
        // so the default of 1 applies, and every output and seeds directory is its own.
        assert!(
            cli.log
                .iter()
                .all(|c| !c.contains(&"--tx-nonce".to_owned()))
        );
        let outs: std::collections::BTreeSet<&str> =
            cli.log[1..].iter().map(|c| flag_of(c, "--out")).collect();
        assert_eq!(outs.len(), 63);
        let names: Vec<String> = cli.requested.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, (0..53).map(validator_name).collect::<Vec<_>>());
        assert_eq!(mode(&layout.seeds()), 0o700);
        for (_, dir) in &cli.requested {
            assert_eq!(mode(dir), 0o700);
            assert_eq!(mode(&dir.join("consensus.seed")), 0o600);
        }
    }

    fn flag_of<'a>(call: &'a [String], name: &str) -> &'a str {
        let at = call.iter().position(|a| a == name).unwrap();
        &call[at + 1]
    }

    #[test]
    fn the_requests_stop_at_the_first_command_that_fails_and_say_what_it_wrote() {
        let base = scratch("fails");
        let layout = Layout::new(base.path().join("ceremony"));
        fs::create_dir(&layout.root).unwrap();
        let accounts = write_keys(&layout, "id-dist").unwrap();
        let (network, milestones) = templates();
        write_inputs(
            &layout,
            "id-dist",
            EPOCH,
            (&network, &milestones),
            &accounts,
        )
        .unwrap();
        let mut cli = FakeCli::new(EPOCH);
        cli.fail_on = Some(format!("--name {}", validator_name(4)));
        let error = make_requests(
            &mut cli,
            Path::new("/bin/heartwood"),
            &budget(),
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap_err();
        assert!(
            error.contains("boom") && error.contains("exit Some(1)"),
            "{error}"
        );
        assert_eq!(
            cli.log.len(),
            1 + 8 + 2 + 5,
            "nothing is run after the failure"
        );
    }

    #[test]
    fn two_assemblies_of_the_inputs_are_equal_and_the_genesis_is_verified() {
        let (layout, mut cli, _keep) = requested("assemble");
        let assembled =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap();
        assert_eq!(assembled.genesis_hash, sha_hex(b"fake genesis"));
        assert_eq!(cli.assemblies, 2);
        assert_eq!(cli.count(&["genesis", "verify"]), 1);
        let last = cli.log.last().unwrap();
        assert_eq!(
            flag_of(last, "--inputs"),
            layout.inputs().display().to_string()
        );
        assert_eq!(
            flag_of(last, "--genesis"),
            layout.out().display().to_string()
        );
    }

    #[test]
    fn assemblies_that_differ_a_failed_verification_or_an_unpinned_hash_stop_the_build() {
        let (layout, mut cli, _keep) = requested("drift");
        cli.drift = true;
        let error =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap_err();
        assert!(
            error.contains("differ") && error.contains("genesis-manifest.json"),
            "{error}"
        );
        assert_eq!(
            cli.count(&["genesis", "verify"]),
            0,
            "verification is not reached"
        );

        let (layout, mut cli, _keep) = requested("verify");
        cli.fail_on = Some("genesis verify".to_owned());
        let error =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap_err();
        assert!(
            error.contains("genesis verify") && error.contains("boom"),
            "{error}"
        );
    }

    #[test]
    fn the_chain_is_read_in_the_blocks_order_and_each_validator_gets_its_own_seeds() {
        let (layout, mut cli, _keep) = requested("chain");
        let assembled =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap();
        let chain = read_chain(&layout, &assembled, b"{}\n".to_vec()).unwrap();
        assert_eq!(chain.validators.len(), 53);
        let names: Vec<&str> = chain.validators.iter().map(|v| v.name.as_str()).collect();
        let expected: Vec<String> = (0..53).rev().map(validator_name).collect();
        assert_eq!(names, expected, "the order is the genesis block's");
        let first = &chain.validators[0];
        assert_eq!(first.name, "validatorca");
        assert_eq!(
            first.consensus_seed.as_str(),
            hex::encode(&seed_of("validatorca", "consensus"))
        );
        assert_eq!(
            first.node_seed.as_str(),
            hex::encode(&seed_of("validatorca", "node"))
        );
        let key =
            MlDsaSeed::from_bytes(Zeroizing::new(seed_of("validatorca", "node"))).public_key();
        assert_eq!(
            first.node_id,
            hex::encode(&node_id(SchemeId::MlDsa65, key.as_bytes()))
        );
        let files: Vec<&str> = chain.files.iter().map(|(n, _)| *n).collect();
        assert_eq!(files, CRYPTO_FILES);
        assert_eq!(chain.files[3].1, b"{}\n");
        assert_eq!(chain.genesis_hash, assembled.genesis_hash);
    }

    #[test]
    fn seeds_that_are_not_the_registered_keys_or_a_seed_file_others_can_read_stop_the_build() {
        let (layout, mut cli, _keep) = requested("seeds");
        let assembled =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap();
        // A valid seed of another validator's key where the registered one belongs.
        let own = layout.seed_dir(3).join("node.seed");
        let other = fs::read_to_string(layout.seed_dir(4).join("node.seed")).unwrap();
        fs::remove_file(&own).unwrap();
        write_new(&own, other.as_bytes(), 0o600).unwrap();
        let error = read_chain(&layout, &assembled, Vec::new()).unwrap_err();
        assert!(error.contains("do not make the keys"), "{error}");
        // The seed file with the wrong permissions.
        fs::remove_file(&own).unwrap();
        write_new(&own, other.as_bytes(), 0o644).unwrap();
        let error = read_chain(&layout, &assembled, Vec::new()).unwrap_err();
        assert!(error.contains("can be reached by others"), "{error}");
    }

    /// The development devnet in `root`, then the whole build on top of it.
    fn built(name: &str) -> (PathBuf, Layout, FakeCli, ScratchDir) {
        let base = scratch(name);
        let root = base.path().join("devnet");
        let layout = Layout::new(base.path().join("ceremony"));
        let mut cli = FakeCli::new(EPOCH);
        let init = ["devnet", "--dir", root.to_str().unwrap(), "init"];
        cli.run(
            Path::new("/bin/heartwood"),
            &init.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            &[],
            Duration::ZERO,
        )
        .unwrap();
        let assembled = build(
            &mut cli,
            &EARLY,
            Path::new("/bin/heartwood"),
            &root,
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap();
        assert_eq!(assembled.genesis_hash, sha_hex(b"fake genesis"));
        (root, layout, cli, base)
    }

    #[test]
    fn the_chain_is_put_in_the_genesis_directory_and_in_every_node_tree() {
        let (root, layout, _, _keep) = built("install");
        let out = layout.out();
        let chain_files: Vec<(&str, Vec<u8>)> = CRYPTO_FILES
            .iter()
            .map(|name| {
                let from = if *name == "milestones.json" {
                    layout.inputs().join(name)
                } else if *name == "exceptions.json" {
                    root.join("genesis/crypto").join(name)
                } else {
                    out.join(name)
                };
                (*name, fs::read(from).unwrap())
            })
            .collect();
        let mut dirs = vec![root.join("genesis/crypto")];
        dirs.extend((1..=5).map(|k| root.join(format!("node{k}/config/crypto"))));
        for dir in dirs {
            for (name, bytes) in &chain_files {
                assert_eq!(
                    &fs::read(dir.join(name)).unwrap(),
                    bytes,
                    "{}/{name}",
                    dir.display()
                );
            }
        }
        // The manifest of the assembled chain stands in each node and in the genesis directory:
        // the start check compares it with the milestones the node loads.
        let manifest = fs::read(out.join("genesis-manifest.json")).unwrap();
        let mut places = vec![root.join("genesis/genesis-manifest.json")];
        places.extend((1..=5).map(|k| root.join(format!("node{k}/config/genesis-manifest.json"))));
        for place in places {
            assert_eq!(fs::read(&place).unwrap(), manifest, "{}", place.display());
        }
        assert!(
            !root.join("genesis/wallets.json").exists(),
            "the development keys are gone"
        );
        let network = json_of(&root.join("node3/config/crypto/network.json"));
        assert_eq!(network["epoch"], EPOCH);
        assert_eq!(network["genesisHash"], sha_hex(b"fake genesis"));
    }

    #[test]
    fn each_node_holds_its_share_of_the_validators_in_the_blocks_order_with_its_node_key() {
        let (root, _, _, _keep) = built("nodes");
        let order: Vec<String> = (0..53).rev().map(validator_name).collect();
        let mut at = 0;
        for (k, size) in [(1, 11), (2, 11), (3, 11), (4, 10), (5, 10)] {
            let config = root.join(format!("node{k}/config"));
            let keys = json_of(&config.join("validators.json"));
            assert_eq!(keys["format"], "heartwood-validator-keys/1");
            let listed = keys["validators"].as_array().unwrap();
            assert_eq!(listed.len(), size);
            for (i, entry) in listed.iter().enumerate() {
                let name = &order[at + i];
                let seed = hex::encode(&seed_of(name, "consensus"));
                assert_eq!(entry["consensus"]["seed"], seed);
                let key =
                    MlDsaSeed::from_bytes(Zeroizing::new(seed_of(name, "consensus"))).public_key();
                assert_eq!(entry["consensus"]["keyId"], hex::encode(&key.key_id().0));
                let sender = Address::from_bytes(sha256(format!("account {name}").as_bytes()));
                assert_eq!(entry["address"], sender.to_text(Hrp::Tice));
            }
            // The node's key is the node seed of the first validator it hosts.
            let first = &order[at];
            let node_key = json_of(&config.join("node-key.json"));
            assert_eq!(node_key["format"], "heartwood-node-key/1");
            assert_eq!(node_key["seed"], hex::encode(&seed_of(first, "node")));
            assert_eq!(mode(&config.join("validators.json")), 0o600);
            assert_eq!(mode(&config.join("node-key.json")), 0o600);
            at += size;
        }
        assert_eq!(at, 53);
    }

    #[test]
    fn peers_and_forgers_pin_the_new_node_ids_and_the_manifest_matches_the_files() {
        let (root, _, _, _keep) = built("manifest");
        let order: Vec<String> = (0..53).rev().map(validator_name).collect();
        let id_of = |name: &str| {
            let key = MlDsaSeed::from_bytes(Zeroizing::new(seed_of(name, "node"))).public_key();
            hex::encode(&node_id(SchemeId::MlDsa65, key.as_bytes()))
        };
        let ids = [0, 11, 22, 33, 43].map(|i| id_of(&order[i]));
        let manifest = json_of(&root.join("devnet.json"));
        let nodes = manifest["nodes"].as_array().unwrap();
        for (k, node) in nodes.iter().enumerate() {
            assert_eq!(node["nodeId"], ids[k]);
            assert_eq!(
                node["validators"].as_array().unwrap().len(),
                [11, 11, 11, 10, 10][k]
            );
        }
        assert_eq!(nodes[3]["validators"][0], order[33]);
        for k in 1..=5 {
            let config = root.join(format!("node{k}/config"));
            let peers = json_of(&config.join("peers.json"));
            let listed = peers["list"].as_array().unwrap();
            assert_eq!(listed.len(), 4);
            for peer in listed {
                let ip = peer["ip"].as_str().unwrap();
                let j: usize = ip.rsplit('.').next().unwrap().parse::<usize>().unwrap() - 10;
                assert_eq!(peer["nodeId"], ids[j - 1], "node {k} pins node {j}");
            }
            let app = json_of(&config.join("app.json"));
            let relay = &app["forger"]["plugins"][0]["options"]["relays"][0];
            assert_eq!(relay["nodeId"], ids[k - 1]);
            // The p2p entry has no node id and stays as it was.
            assert!(
                app["relay"]["plugins"][0]["options"]["devnet"]
                    .get("nodeId")
                    .is_none()
            );
        }
        assert_eq!(manifest["genesisHash"], sha_hex(b"fake genesis"));
        assert_eq!(manifest["epoch"], EPOCH);
        for name in CRYPTO_FILES {
            let bytes = fs::read(root.join("genesis/crypto").join(name)).unwrap();
            assert_eq!(manifest["crypto"][name], sha_hex(&bytes), "{name}");
        }
        // The driver reads the manifest and finds the host of every validator.
        let driver =
            Manifest::parse(&fs::read_to_string(root.join("devnet.json")).unwrap()).unwrap();
        let host = driver.host_of();
        assert_eq!(host.len(), 53);
        assert_eq!(host["validatorca"], 1);
        assert_eq!(host["validatoraa"], 5);
        assert_eq!(driver.genesis_hash, sha_hex(b"fake genesis"));
    }

    #[test]
    fn a_ceremony_directory_of_an_earlier_ceremony_is_never_reused() {
        let (root, layout, _, _keep) = built("again");
        let mut cli = FakeCli::new(EPOCH);
        let error = build(
            &mut cli,
            &EARLY,
            Path::new("/bin/heartwood"),
            &root,
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap_err();
        assert!(
            error.contains("File exists") || error.contains("exists"),
            "{error}"
        );
        assert!(cli.log.is_empty(), "no command ran");
    }

    /// A clock that moves 20 s on at every question.
    struct Ticking(std::cell::Cell<i64>);

    impl Clock for Ticking {
        fn now_ms(&self) -> i64 {
            let now = self.0.get();
            self.0.set(now + 20_000);
            now
        }

        fn sleep_ms(&self, _: u64) {}
    }

    /// A development devnet written by the stand-in `init`, and the paths of a ceremony beside it.
    fn initialised(name: &str) -> (PathBuf, Layout, FakeCli, ScratchDir) {
        let base = scratch(name);
        let root = base.path().join("devnet");
        let mut cli = FakeCli::new(EPOCH);
        let init = ["devnet", "--dir", root.to_str().unwrap(), "init"];
        let init: Vec<String> = init.iter().map(|s| (*s).to_owned()).collect();
        cli.run(Path::new("/bin/heartwood"), &init, &[], Duration::ZERO)
            .unwrap();
        (root, Layout::new(base.path().join("ceremony")), cli, base)
    }

    #[test]
    fn the_ceremony_stops_before_the_command_that_would_run_too_close_to_the_epoch() {
        let (root, layout, mut cli, _keep) = initialised("budget");
        let epoch = crate::live_id::cmd::epoch_ms(EPOCH).unwrap();
        // 200 s left, 20 s gone at every question: the commands begin with 200, 180, ... 60 s
        // left and the next one is not run.
        let clock = Ticking(std::cell::Cell::new(epoch - 200_000));
        let error = build(
            &mut cli,
            &clock,
            Path::new("/bin/heartwood"),
            &root,
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap_err();
        assert!(
            error.contains("ms are left to the epoch before `heartwood genesis"),
            "{error}"
        );
        assert!(error.contains("DIST_EPOCH_DELAY"), "{error}");
        assert_eq!(
            cli.log.len() - 1,
            8,
            "eight commands ran, after the stand-in's init"
        );
        let manifest = json_of(&root.join("devnet.json"));
        assert_eq!(
            manifest["genesisHash"],
            "dd".repeat(32),
            "the development chain stands"
        );
    }

    #[test]
    fn a_seed_file_that_is_a_link_is_not_read() {
        let (layout, mut cli, _keep) = requested("link");
        let assembled =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap();
        let seed = layout.seed_dir(5).join("consensus.seed");
        let copy = layout.seed_dir(5).join("copy.seed");
        fs::copy(&seed, &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&seed).unwrap();
        std::os::unix::fs::symlink(&copy, &seed).unwrap();
        let error = read_chain(&layout, &assembled, Vec::new()).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
    }

    #[test]
    fn the_debug_form_of_the_chain_names_the_validators_and_leaves_their_seeds_out() {
        let (layout, mut cli, _keep) = requested("debug");
        let assembled =
            assemble(&mut cli, Path::new("/bin/heartwood"), &budget(), &layout).unwrap();
        let chain = read_chain(&layout, &assembled, Vec::new()).unwrap();
        let text = format!("{chain:?}");
        assert!(text.contains("validatoraa"));
        for role in ["consensus", "node"] {
            assert!(
                !text.contains(&hex::encode(&seed_of("validatoraa", role))),
                "{role}"
            );
        }
    }

    #[test]
    fn a_node_id_beside_an_address_that_is_no_node_or_a_peer_list_of_the_wrong_length_is_an_error()
    {
        let (root, layout, mut cli, _keep) = initialised("ids");
        let peers = root.join("node2/config/peers.json");
        let mut value = json_of(&peers);
        value["list"][0]["ip"] = json!("127.0.0.99");
        fs::write(&peers, value.to_string()).unwrap();
        let error = build(
            &mut cli,
            &EARLY,
            Path::new("/bin/heartwood"),
            &root,
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap_err();
        assert!(error.contains("is not a node of the devnet"), "{error}");

        let (root, layout, mut cli, _keep) = initialised("ids-short");
        let peers = root.join("node3/config/peers.json");
        let mut value = json_of(&peers);
        value["list"].as_array_mut().unwrap().pop();
        fs::write(&peers, value.to_string()).unwrap();
        let error = build(
            &mut cli,
            &EARLY,
            Path::new("/bin/heartwood"),
            &root,
            &layout,
            "id-dist",
            EPOCH,
        )
        .unwrap_err();
        assert!(
            error.contains("node3's peers.json names 3 node ids, 4 are expected"),
            "{error}"
        );
    }
}
