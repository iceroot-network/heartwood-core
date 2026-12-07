//! The commands of the stage runs of the asset release (`ladder-*`, `gen1-*`, `soak-*`): their
//! arguments and the driver that builds a stage, prints it or posts it, and prints what the stage tells
//! a later step (`fact<TAB>kind<TAB>label<TAB>value`). The command line of `heartwood-txgen` takes
//! [`MixCommand`] as one flattened group of subcommands and hands the arguments it shares to [`run`].
//!
//! - `ladder-give`, `ladder-timelock`, `ladder-swap`, `ladder-exit` ([`crate::ladder`]).
//! - `gen1-team-vote`, `gen1-team-lock`, `gen1-flagship` ([`crate::gen1`]).
//! - `soak-setup`, `soak-mix` ([`crate::soak`]).
//! - `load-setup` ([`crate::rootmix`]): phase 1 of `soak-setup` only, the pay of the 12 senders (or
//!   `--senders N`, up to 1,024), ROOT only.
//! - `ramp` ([`crate::ramp`]): the soak's cast at a rate that rises by steps, until a stop reason.
//!   `--mix root` offers the ROOT-only cycle of [`crate::rootmix`].
//!
//! `load-setup` and `ramp` exit with [`EXIT_UNREACHABLE`] (3) when the node cannot be reached before
//! any post, so that a harness reads the run as not runnable.
//!
//! `soak-mix` is the one command that runs for the length of a run: once a block it reads the tip and
//! the cast's accounts, posts the block's batch and prints one line, and it ends after `--blocks`
//! blocks with the line `soak-summary`; its exit code is 0 when the accepted transactions averaged at
//! least [`crate::soak::MIN_PER_BLOCK`] a block. `ramp` is the soak's cast offered at a rate that
//! rises by steps; it runs until a reason in [`crate::ramp::StopReason`] and prints it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand, ValueEnum};
use heartwood_primitives::hex;
use serde_json::Value;

use crate::api::{Api, Http, SUBMIT_LIMIT, account_state, block_transactions, submit, unattested};
use crate::assets::Staged;
use crate::devnet::Devnet;
use crate::edge::Edge;
use crate::gen1::{self, Account, Tranche};
use crate::ladder::{self, Params};
use crate::locks::asset_of;
use crate::make::Maker;
use crate::plan::{Plan, Planned, alone, root};
use crate::ramp::{Config, Direct, Growth, Made, ProcEnv, Ramp, Source, Spread, relay_of};
use crate::rootmix::{self, RootMix};
use crate::run::{AttestWait, Runner, Verdict};
use crate::soak::{self, Read, Soak, SoakCast, Tick};
use crate::{Error, Result, fail};

/// The exit code of `load-setup` and of `ramp` when the node cannot be reached before any post.
pub const EXIT_UNREACHABLE: u8 = 3;

/// How long each step of a call to the node may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// The polls before a phase is given up: five minutes.
const CONFIRM_POLLS: u32 = 150;

/// The validators a soak's votes pick from.
const VOTE_POOL: usize = 30;

/// Every how many blocks the soak looks again for the validators its votes name being online.
const VOTE_CHECK_EVERY: u64 = 10;

/// The arguments of a ladder stage.
#[derive(Debug, Args)]
pub struct LadderArgs {
    /// The seed of the lock cast, when it is not the run's `--seed` (the asset cast's).
    #[arg(long)]
    pub lock_seed: Option<String>,
    /// A name added to the labels of the facts the stage prints, for a run that holds several tokens.
    #[arg(long)]
    pub tag: Option<String>,
}

/// The arguments of a stage of the first-generation rehearsal.
#[derive(Debug, Args)]
pub struct Gen1Args {
    /// The ceremony's keys directory: `pool_team_account.seed`, `pool_team_member_0.seed` and so on.
    #[arg(long)]
    pub keys: PathBuf,
    /// The schedule file of `heartwood genesis team-lock build` (`gen1-team-lock`).
    #[arg(long)]
    pub schedule: Option<PathBuf>,
    /// The pool that pays the flagship rehearsal's accounts (`gen1-flagship`).
    #[arg(long, default_value = gen1::DEFAULT_FUNDING_POOL)]
    pub funding_pool: String,
}

/// The arguments of the soak.
#[derive(Debug, Args)]
pub struct SoakArgs {
    /// The blocks the run lasts: five rounds of 53.
    #[arg(long, default_value_t = 265)]
    pub blocks: u64,
    /// The transactions of each block's batch.
    #[arg(long, default_value_t = soak::PER_BLOCK)]
    pub per_block: usize,
    /// How long to wait between two reads of the tip.
    #[arg(long, default_value_t = 500)]
    pub poll_ms: u64,
    /// The seconds a slot lasts.
    #[arg(long, default_value_t = 8)]
    pub block_time: u64,
}

/// The arguments of `load-setup`.
#[derive(Debug, Args)]
pub struct LoadArgs {
    /// The senders to pay, 12 to 1,024: the first N senders of the seed (the 12 of the default are
    /// the first 12 of any count).
    #[arg(long, default_value_t = 12, value_parser = senders_in_range)]
    pub senders: usize,
}

fn senders_in_range(text: &str) -> std::result::Result<usize, String> {
    let n: usize = text
        .parse()
        .map_err(|_| format!("{text:?} is not a number"))?;
    rootmix::check_senders(n).map_err(|e| e.0)
}

/// `--senders` belongs to the ROOT-only mix: the others have their own cast of 12.
pub fn check_senders_of_mix(mix: RampMix, senders: usize) -> Result<()> {
    if mix != RampMix::Root && senders != soak::SENDERS {
        return Err(Error(
            "--senders is for --mix root (the other mixes have their own cast of 12)".to_owned(),
        ));
    }
    Ok(())
}

/// What the ramp offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RampMix {
    /// The full mix of the soak: transfers and burns of ROOT and of the asset, votes, locks, swaps.
    Soak,
    /// Transfers of 1 ROOT between the soak's senders only.
    Transfer,
    /// A cycle of 10, ROOT only and no vote: six transfers of 1 ROOT, three multipayments of 2 to 16
    /// recipients, one burn of the minimum (the senders are paid by `load-setup`).
    Root,
}

/// The arguments of the ramp.
#[derive(Debug, Args)]
pub struct RampArgs {
    /// The rate of the first step, transactions a second.
    #[arg(long, default_value_t = 4.0)]
    pub start_rate: f64,
    /// The transactions a second each step adds.
    #[arg(long, default_value_t = 4.0, conflicts_with = "factor")]
    pub step: f64,
    /// The factor each step multiplies the rate by (instead of `--step`).
    #[arg(long)]
    pub factor: Option<f64>,
    /// The blocks a step lasts.
    #[arg(long, default_value_t = 20)]
    pub step_blocks: u32,
    /// The most steps.
    #[arg(long, default_value_t = 12)]
    pub steps: u32,
    /// The highest rate offered, transactions a second.
    #[arg(long, default_value_t = 60.0)]
    pub max_rate: f64,
    /// What to offer.
    #[arg(long, value_enum, default_value = "soak")]
    pub mix: RampMix,
    /// The senders of the `root` mix, 12 to 1,024 (place n belongs to sender n % N); the pay is
    /// `load-setup --senders N` with the same N and seed.
    #[arg(long, default_value_t = 12, value_parser = senders_in_range)]
    pub senders: usize,
    /// When the chain-ceiling rule fires, print one `ramp-ceiling` line and keep posting through the
    /// remaining steps; `pool_full` and `sender_pool_limit` refusals are counted per step and do not
    /// count toward `--max-refused-percent`.
    #[arg(long)]
    pub hold_at_ceiling: bool,
    /// The seconds a slot lasts.
    #[arg(long, default_value_t = 8)]
    pub block_time: u64,
    /// The slots without a block after which the chain counts as stalled.
    #[arg(long, default_value_t = 3)]
    pub stall_slots: u32,
    /// The full blocks in a row, with the pool growing, that make the chain's ceiling.
    #[arg(long, default_value_t = 3)]
    pub pinned_blocks: usize,
    /// The answers of 429 a step may have.
    #[arg(long, default_value_t = 5)]
    pub max_limited: u32,
    /// The percentage of a step's valid transactions the node may refuse with a code.
    #[arg(long, default_value_t = 5.0)]
    pub max_refused_percent: f64,
    /// The failed calls in a row that end the ramp.
    #[arg(long, default_value_t = 3)]
    pub max_failed_calls: u32,
    /// The wall-clock cap, seconds.
    #[arg(long, default_value_t = 3600)]
    pub wall_cap_s: u64,
    /// The resident memory of one recorded process above which the ramp stops, MiB.
    #[arg(long)]
    pub rss_cap_mb: Option<u64>,
    /// The bytes of the recorded stores together above which the ramp stops, MiB.
    #[arg(long)]
    pub disk_cap_mb: Option<u64>,
    /// The free disk below which the ramp stops, GiB (needs `--disk-path`).
    #[arg(long, requires = "disk_path")]
    pub disk_floor_gb: Option<u64>,
    /// A path on the disk whose free space is read.
    #[arg(long)]
    pub disk_path: Option<PathBuf>,
    /// The file of recorded processes, `name<TAB>pid[<TAB>store]` a line (the memory sampler's).
    #[arg(long)]
    pub watch: Option<PathBuf>,
    /// The file whose presence stops the ramp.
    #[arg(long)]
    pub stop_file: Option<PathBuf>,
    /// The API of another node, read for the nodes' agreement; repeat for several.
    #[arg(long = "peer-node")]
    pub peer_nodes: Vec<SocketAddr>,
    /// The blocks the recovery check waits after the load is off.
    #[arg(long, default_value_t = 40)]
    pub recover_blocks: u32,
    /// How long to wait between two reads of the tip.
    #[arg(long, default_value_t = 500)]
    pub poll_ms: u64,
    /// A file the outcome is written to as JSON.
    #[arg(long)]
    pub json: Option<PathBuf>,
}

/// The stage runs' commands.
#[derive(Debug, Subcommand)]
pub enum MixCommand {
    /// The creator gives the lock cast's poster 1,000 units of the first created asset.
    #[command(name = "ladder-give")]
    LadderGive(LadderArgs),
    /// The poster makes a time-locked transfer of the token to the lock cast's third party.
    #[command(name = "ladder-timelock")]
    LadderTimelock(LadderArgs),
    /// The poster offers the token for ROOT and the third party takes the offer.
    #[command(name = "ladder-swap")]
    LadderSwap(LadderArgs),
    /// The poster exits part of the token with a memo; an exit of ROOT is refused.
    #[command(name = "ladder-exit")]
    LadderExit(LadderArgs),
    /// The asset cast's creator makes the first asset (no second asset, no list).
    #[command(name = "ladder-create")]
    LadderCreate(LadderArgs),
    /// The cases of an open entry of the token: refusals of the poster and of the third party, the
    /// authority's own updates and the poster's burn.
    #[command(name = "ladder-revoke")]
    LadderRevoke(LadderArgs),
    /// The third party exits the claimed units of the token with a memo.
    #[command(name = "ladder-claimed-exit")]
    LadderClaimedExit(LadderArgs),
    /// The Team account votes with 20 entries.
    #[command(name = "gen1-team-vote")]
    Gen1TeamVote(Gen1Args),
    /// The 16 drafts of the schedule, signed by two of the Team account's three members.
    #[command(name = "gen1-team-lock")]
    Gen1TeamLock(Gen1Args),
    /// The flagship-shaped rehearsal under a neutral name.
    #[command(name = "gen1-flagship")]
    Gen1Flagship(Gen1Args),
    /// Pay the soak's cast, make and give the asset, put every key on chain.
    #[command(name = "soak-setup")]
    SoakSetup,
    /// Pay the load's senders (12 by default, `--senders N`), ROOT only: phase 1 of soak-setup (no
    /// asset, no lock, no vote).
    #[command(name = "load-setup")]
    LoadSetup(LoadArgs),
    /// The full mix at 20 or more transactions a block for the length of the run.
    #[command(name = "soak-mix")]
    SoakMix(SoakArgs),
    /// The soak's cast at a rate that rises by steps until the chain's ceiling or a failure.
    #[command(name = "ramp")]
    Ramp(Box<RampArgs>),
}

/// What the command line shares with the commands of this module.
pub struct Common<'a> {
    /// The devnet's directory.
    pub dir: &'a Path,
    /// The API of the node to post to.
    pub node: Option<SocketAddr>,
    /// The other relays a ramp posts to, besides `node`.
    pub spread: &'a [SocketAddr],
    /// The tip of an offline run.
    pub tip: Option<u32>,
    /// The seed.
    pub seed: &'a str,
    /// Print the bytes of each transaction too.
    pub hex: bool,
    /// The block at which the asset release takes effect.
    pub activation: Option<u32>,
    /// The slot of the block after the tip.
    pub slot: Option<u32>,
    /// The expiry height of a hash lock or an offer.
    pub expiry: Option<u32>,
    /// The asset a ladder stage acts on (`root` or 64 hexadecimal digits).
    pub asset: Option<&'a str>,
    /// The escrow ids the stage acts on (64 hexadecimal digits each).
    pub locks: &'a [String],
}

enum Mode {
    Offline { tip: u32 },
    Online { http: Http },
}

fn mode_of(common: &Common<'_>) -> Result<Mode> {
    match (common.node, common.tip) {
        (Some(node), _) => Ok(Mode::Online {
            http: Http {
                node,
                timeout: CALL_TIMEOUT,
            },
        }),
        (None, Some(tip)) => Ok(Mode::Offline { tip }),
        (None, None) => Err(Error("give --node, or --offline with --tip".to_owned())),
    }
}

/// The nonce the pool shows for `address`, 0 offline.
fn pool_nonce(mode: &Mode, dev: &Devnet, address: &heartwood_primitives::Address) -> Result<u64> {
    match mode {
        Mode::Offline { .. } => Ok(0),
        Mode::Online { http } => {
            Ok(account_state(http, &dev.name, &address.to_text(dev.hrp()))?.mempool_nonce)
        }
    }
}

fn tip_of(mode: &Mode, dev: &Devnet, address: &heartwood_primitives::Address) -> Result<u32> {
    match mode {
        Mode::Offline { tip } => Ok(*tip),
        Mode::Online { http } => {
            Ok(account_state(http, &dev.name, &address.to_text(dev.hrp()))?.tip)
        }
    }
}

/// One line per transaction: the stage, the operation, the nonce, the sender, the id, the size.
fn line(stage: &str, item: &Planned, sender: &str, bytes: bool) -> String {
    let (id, size) = (item.tx.id().to_hex(), item.tx.len());
    let mut text = format!(
        "{stage}\t{}\tnonce {}\t{sender}\t{id}\t{size} bytes",
        item.operation(),
        item.nonce
    );
    if let Some(code) = item.expect {
        text.push_str(&format!("\texpects {code}"));
    }
    if bytes {
        text.push_str(&format!("\t{}", hex::encode(item.tx.bytes())));
    }
    text
}

fn print_verdicts(verdicts: &[Verdict]) -> ExitCode {
    for (at, verdict) in verdicts.iter().enumerate() {
        let (expected, got) = (verdict.expected, &verdict.got);
        let word = if verdict.agrees() { "ok" } else { "MISMATCH" };
        println!(
            "{at}\t{}\texpected {expected:?}\tgot {got:?}\t{word}",
            verdict.operation
        );
    }
    if verdicts.iter().all(Verdict::agrees) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Print a staged edge (offline) or run it against the node, then print its facts.
fn drive(common: &Common<'_>, mode: &Mode, dev: &Devnet, staged: &Staged) -> Result<ExitCode> {
    let edge: &Edge = &staged.edge;
    let code = match mode {
        Mode::Offline { .. } => {
            for phase in edge.phases.iter().filter(|phase| phase.posts()) {
                for item in &phase.stage().items {
                    let sender = item.sender.to_text(dev.hrp());
                    println!("{}", line(phase.stage().name, item, &sender, common.hex));
                }
            }
            ExitCode::SUCCESS
        }
        Mode::Online { http } => {
            let report = |item: &Planned, sender: &str| {
                println!("{}", line("posted", item, sender, common.hex));
            };
            let pause = |time: Duration| std::thread::sleep(time);
            let waited = |wait: &AttestWait| {
                println!(
                    "waited\t{}\t{} named\t{} without an attestation at first\t{} asks again\t{} ms",
                    wait.stage,
                    wait.named,
                    wait.missing_first.len(),
                    wait.polls,
                    wait.elapsed.as_millis()
                );
            };
            let runner = Runner {
                api: http,
                network: &dev.name,
                pause: &pause,
                polls: CONFIRM_POLLS,
                report: &report,
                waited: &waited,
            };
            print_verdicts(&runner.edge(dev, edge)?)
        }
    };
    if code == ExitCode::SUCCESS {
        staged
            .facts
            .iter()
            .for_each(|fact| println!("{}", fact.line()));
    }
    Ok(code)
}

/// Run `command`.
pub fn run(common: &Common<'_>, command: &MixCommand) -> Result<ExitCode> {
    match command {
        MixCommand::LadderGive(args)
        | MixCommand::LadderTimelock(args)
        | MixCommand::LadderSwap(args)
        | MixCommand::LadderExit(args)
        | MixCommand::LadderCreate(args)
        | MixCommand::LadderRevoke(args)
        | MixCommand::LadderClaimedExit(args) => run_ladder(common, command, args),
        MixCommand::Gen1TeamVote(args)
        | MixCommand::Gen1TeamLock(args)
        | MixCommand::Gen1Flagship(args) => run_gen1(common, command, args),
        MixCommand::SoakSetup => run_setup(common),
        MixCommand::LoadSetup(args) => run_load_setup(common, args),
        MixCommand::SoakMix(args) => run_soak(common, args),
        MixCommand::Ramp(args) => run_ramp(common, args),
    }
}

fn ladder_name(command: &MixCommand) -> &'static str {
    match command {
        MixCommand::LadderGive(_) => "ladder-give",
        MixCommand::LadderTimelock(_) => "ladder-timelock",
        MixCommand::LadderSwap(_) => "ladder-swap",
        MixCommand::LadderCreate(_) => "ladder-create",
        MixCommand::LadderRevoke(_) => "ladder-revoke",
        MixCommand::LadderClaimedExit(_) => "ladder-claimed-exit",
        _ => "ladder-exit",
    }
}

fn run_ladder(common: &Common<'_>, command: &MixCommand, args: &LadderArgs) -> Result<ExitCode> {
    let dev = Devnet::load(common.dir)?;
    let cast = crate::plan::Cast::new(common.seed)?;
    let mode = mode_of(common)?;
    let source = dev
        .accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))?;
    let tip = tip_of(&mode, &dev, &source.address)?;
    let name = ladder_name(command);
    let ctx = crate::assets::Ctx {
        dev: &dev,
        cast: &cast,
        seed: common.seed,
        tip,
        activation: common.activation,
        source_nonce: 0,
    };
    let mut params = Params {
        lock_seed: args.lock_seed.clone(),
        asset: common.asset.map(asset_of).transpose()?,
        slot: common.slot,
        expiry: common.expiry,
        nonces: Vec::new(),
        lock: crate::locks::escrow_ids(common.locks)?.first().copied(),
        tag: args.tag.clone(),
    };
    for address in ladder::actors(name, &ctx, &params)? {
        let nonce = pool_nonce(&mode, &dev, &address)?;
        params.nonces.push((address, nonce));
    }
    let staged = ladder::stage(name, &ctx, &params)?;
    drive(common, &mode, &dev, &staged)
}

fn run_gen1(common: &Common<'_>, command: &MixCommand, args: &Gen1Args) -> Result<ExitCode> {
    let dev = gen1::load_chain(common.dir)?;
    let mode = mode_of(common)?;
    let name = match command {
        MixCommand::Gen1TeamVote(_) => "gen1-team-vote",
        MixCommand::Gen1TeamLock(_) => "gen1-team-lock",
        _ => "gen1-flagship",
    };
    let team: Account = gen1::pool_account(&args.keys, "team")?;
    let funder: Account = if name == "gen1-flagship" {
        gen1::pool_account(&args.keys, &args.funding_pool)?
    } else {
        gen1::pool_account(&args.keys, "team")?
    };
    let tip = tip_of(&mode, &dev, &team.account.address)?;
    let schedule: Vec<Tranche> = match (&args.schedule, name) {
        (Some(path), "gen1-team-lock") => gen1::read_schedule(
            &std::fs::read_to_string(path).map_err(fail(&format!("reading {}", path.display())))?,
        )?,
        (None, "gen1-team-lock") => {
            return Err(Error("gen1-team-lock needs --schedule".to_owned()));
        }
        _ => Vec::new(),
    };
    let mut nonces = Vec::new();
    for address in gen1::actors(name, &team, &funder, common.seed)? {
        nonces.push((address, pool_nonce(&mode, &dev, &address)?));
    }
    let validators = gen1::validator_names();
    let ctx = gen1::Ctx {
        dev: &dev,
        seed: common.seed,
        tip,
        activation: common.activation,
        team: &team,
        funder: &funder,
        validators: &validators,
        nonces: &nonces,
        slot: common.slot,
        expiry: common.expiry,
        schedule: &schedule,
    };
    let staged = gen1::stage(name, &ctx)?;
    drive(common, &mode, &dev, &staged)
}

/// The seed a command uses when `--seed` is not given: the load commands' own, the generator's
/// default for the others.
pub fn default_seed(command: &MixCommand) -> &'static str {
    match command {
        MixCommand::LoadSetup(_) => rootmix::LOAD_SEED,
        MixCommand::Ramp(args) if args.mix == RampMix::Root => rootmix::LOAD_SEED,
        _ => "txgen",
    }
}

/// What a command prints, and the exit code, when the node it is to post to cannot be reached.
fn unreachable(error: &Error) -> ExitCode {
    eprintln!("the node cannot be reached: {error}");
    ExitCode::from(EXIT_UNREACHABLE)
}

fn run_load_setup(common: &Common<'_>, args: &LoadArgs) -> Result<ExitCode> {
    let dev = Devnet::load(common.dir)?;
    let mode = mode_of(common)?;
    let source = dev
        .accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))?;
    let (tip, nonce) = match &mode {
        Mode::Offline { tip } => (*tip, 0),
        Mode::Online { http } => {
            match account_state(http, &dev.name, &source.address.to_text(dev.hrp())) {
                Ok(state) => (state.tip, state.mempool_nonce),
                Err(error) => return Ok(unreachable(&error)),
            }
        }
    };
    let height = tip.saturating_add(1);
    let per_phase = dev
        .params_in_force(height, common.activation)
        .max_transactions
        .map_or(rootmix::PAY_PER_PHASE, |n| {
            rootmix::PAY_PER_PHASE.min(usize::try_from(n).unwrap_or(usize::MAX).max(1))
        });
    let staged = rootmix::setup_for(
        &dev,
        common.seed,
        args.senders,
        tip,
        common.activation,
        nonce,
        per_phase,
    )?;
    drive(common, &mode, &dev, &staged)
}

fn run_setup(common: &Common<'_>) -> Result<ExitCode> {
    let dev = Devnet::load(common.dir)?;
    let mode = mode_of(common)?;
    let source = dev
        .accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))?;
    let tip = tip_of(&mode, &dev, &source.address)?;
    let nonce = pool_nonce(&mode, &dev, &source.address)?;
    let staged = soak::setup(&dev, common.seed, tip, common.activation, nonce)?;
    drive(common, &mode, &dev, &staged)
}

/// The slot the wall clock is in, by the network's epoch.
pub(crate) struct SlotClock {
    epoch_unix: u64,
    block_time: u64,
}

impl SlotClock {
    pub(crate) fn read(dir: &Path, block_time: u64) -> Result<SlotClock> {
        let path = dir.join("genesis").join("crypto").join("network.json");
        let text =
            std::fs::read_to_string(&path).map_err(fail(&format!("reading {}", path.display())))?;
        let network: Value = serde_json::from_str(&text).map_err(fail("network.json"))?;
        let epoch = network
            .get("epoch")
            .and_then(Value::as_str)
            .ok_or_else(|| Error("network.json has no epoch".to_owned()))?;
        let epoch_unix = heartwood_crypto::managers::epoch_seconds(epoch)
            .ok_or_else(|| Error(format!("{epoch:?} is not an epoch")))?;
        Ok(SlotClock {
            epoch_unix: u64::from(epoch_unix),
            block_time: block_time.max(1),
        })
    }

    pub(crate) fn slot_now(&self) -> u32 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        u32::try_from(now.saturating_sub(self.epoch_unix) / self.block_time).unwrap_or(u32::MAX)
    }
}

/// The transactions of a ramp: the soak's cast, as the soak posts it.
struct RampSource<'a> {
    api: &'a (dyn Api + Sync),
    /// The relays after `api`, in the order of the spread list; empty for one node.
    others: Vec<&'a (dyn Api + Sync)>,
    dev: &'a Devnet,
    soak: Soak,
    clock: SlotClock,
    slot: Option<u32>,
    activation: Option<u32>,
    mix: RampMix,
    /// The generator of the `root` mix.
    root: RootMix,
    batches: u64,
    votes_on: bool,
    counter: usize,
    /// The last block whose transactions were read, for the claims that wait for their locks.
    seen: Option<u32>,
}

impl<'a> RampSource<'a> {
    /// Read the blocks after the last one read, and tell the mix which locks they hold. The first
    /// call reads none: the mix has made no lock before it.
    fn read_blocks(&mut self, tip: u32) -> Result<()> {
        let from = self.seen.unwrap_or(tip).saturating_add(1);
        let mut included = std::collections::HashSet::new();
        for height in from..=tip {
            included.extend(block_transactions(self.api, &self.dev.name, height)?);
        }
        self.soak.confirm(&included);
        self.seen = Some(tip.max(self.seen.unwrap_or(0)));
        Ok(())
    }

    /// The relay that takes the transactions of the sender with the number `sender`: the one
    /// [`relay_of`] names, `api` being relay 0.
    fn relay(&self, sender: usize) -> &'a (dyn Api + Sync) {
        match relay_of(sender, self.others.len() + 1) {
            0 => self.api,
            at => self.others[at - 1],
        }
    }

    /// The state of every account of the soak's cast, each read from its own relay.
    fn reads(&self) -> Result<Vec<Read>> {
        self.reads_of(
            &self
                .soak
                .actors()
                .into_iter()
                .enumerate()
                .collect::<Vec<_>>(),
        )
    }

    /// The state of each account, given with its sender number, read from the relay its
    /// transactions are posted to: that relay's pool count is the nonce its next transaction takes.
    fn reads_of(&self, senders: &[(usize, heartwood_primitives::Address)]) -> Result<Vec<Read>> {
        /// Reads in flight at one relay.
        const IN_FLIGHT: usize = 8;
        let hrp = self.dev.hrp();
        let relays = self.others.len() + 1;
        let mut by_relay: Vec<Vec<usize>> = vec![Vec::new(); relays];
        for (at, (number, _)) in senders.iter().enumerate() {
            by_relay[relay_of(*number, relays)].push(at);
        }
        let read_one = |at: usize| -> Result<Read> {
            let (number, address) = &senders[at];
            let state = account_state(self.relay(*number), &self.dev.name, &address.to_text(hrp))?;
            Ok(Read {
                address: *address,
                nonce: state.nonce,
                mempool_nonce: state.mempool_nonce,
            })
        };
        let read_one = &read_one;
        // Each relay is read on its own thread, with up to IN_FLIGHT reads at a time; the
        // answers go back to the places of the senders they belong to.
        let mut slots: Vec<Option<Result<Read>>> = (0..senders.len()).map(|_| None).collect();
        std::thread::scope(|scope| {
            let mut relay_threads = Vec::new();
            for list in by_relay.iter().filter(|list| !list.is_empty()) {
                relay_threads.push(scope.spawn(move || {
                    std::thread::scope(|inner| {
                        let workers: Vec<_> = list
                            .chunks(list.len().div_ceil(IN_FLIGHT))
                            .map(|chunk| {
                                inner.spawn(move || {
                                    chunk
                                        .iter()
                                        .map(|at| (*at, read_one(*at)))
                                        .collect::<Vec<_>>()
                                })
                            })
                            .collect();
                        workers
                            .into_iter()
                            .flat_map(|w| w.join().expect("a read thread"))
                            .collect::<Vec<_>>()
                    })
                }));
            }
            for thread in relay_threads {
                for (at, result) in thread.join().expect("a relay thread") {
                    slots[at] = Some(result);
                }
            }
        });
        slots
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(Error("a sender was not read".to_owned()))))
            .collect()
    }
}

impl Source for RampSource<'_> {
    fn batch(&mut self, tip: u32, count: usize) -> Result<Vec<Made>> {
        if self.mix == RampMix::Root {
            let actors = self.root.actors();
            let numbered = self
                .root
                .senders_for(count)
                .into_iter()
                .map(|address| {
                    actors
                        .iter()
                        .position(|a| *a == address)
                        .map(|number| (number, address))
                        .ok_or_else(|| Error("a sender is not of the load".to_owned()))
                })
                .collect::<Result<Vec<_>>>()?;
            let reads = self.reads_of(&numbered)?;
            let batch = self
                .root
                .batch(self.dev, tip, self.activation, &reads, count)?;
            self.batches += 1;
            return batch
                .into_iter()
                .map(|(_, item)| {
                    let sender = actors
                        .iter()
                        .position(|a| *a == item.sender)
                        .ok_or_else(|| Error("a sender is not of the load".to_owned()))?;
                    Ok(Made {
                        sender,
                        bytes: item.tx.bytes().to_vec(),
                    })
                })
                .collect();
        }
        let reads = self.reads()?;
        // An account's number is its place in the cast, the same in every batch.
        let numbers: Vec<heartwood_primitives::Address> = self
            .soak
            .cast()
            .all()
            .iter()
            .map(|wallet| wallet.address)
            .collect();
        let number = |address: &heartwood_primitives::Address| -> Result<usize> {
            numbers
                .iter()
                .position(|a| a == address)
                .ok_or_else(|| Error("a sender is not of the cast".to_owned()))
        };
        let out = match self.mix {
            RampMix::Soak => {
                self.read_blocks(tip)?;
                if !self.votes_on && self.batches.is_multiple_of(VOTE_CHECK_EVERY) {
                    self.votes_on =
                        unattested(self.api, &self.dev.name, self.soak.voted_names())?.is_empty();
                    self.soak.set_votes(self.votes_on);
                }
                let tick = Tick {
                    tip,
                    slot: self.slot.unwrap_or_else(|| self.clock.slot_now()),
                };
                self.soak
                    .batch(self.dev, tick, &reads, count)?
                    .into_iter()
                    .map(|(_, item)| {
                        Ok(Made {
                            sender: number(&item.sender)?,
                            bytes: item.tx.bytes().to_vec(),
                        })
                    })
                    .collect::<Result<Vec<Made>>>()?
            }
            RampMix::Root => {
                return Err(Error(
                    "the root mix is made by its own generator".to_owned(),
                ));
            }
            RampMix::Transfer => {
                let height = tip.saturating_add(1);
                let params = self.dev.params_in_force(height, self.activation);
                let maker = Maker::new(&self.dev.scope, params, height);
                let mut plan = Plan::new(&maker);
                let senders = &self.soak.cast().senders;
                for wallet in senders {
                    let read = reads
                        .iter()
                        .find(|r| r.address == wallet.address)
                        .ok_or_else(|| Error("a sender was not read".to_owned()))?;
                    plan.nonces.0.push((wallet.address, read.mempool_nonce));
                }
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    let from = self.counter % senders.len();
                    self.counter += 1;
                    let (a, b) = (&senders[from], &senders[(from + 1) % senders.len()]);
                    let item = plan.transfer(a, &alone(a), &[(b.address, root(1))], None)?;
                    out.push(Made {
                        sender: number(&a.address)?,
                        bytes: item.tx.bytes().to_vec(),
                    });
                }
                out
            }
        };
        self.batches += 1;
        Ok(out)
    }
}

/// The soak mix of a ramp: it waits for the blocks that hold what a transaction depends on, and its
/// time locks unlock past the round (a genesis seats as many validators as a round has slots).
fn ramp_soak(dev: &Devnet, seed: &str, names: Vec<String>, activation: Option<u32>) -> Soak {
    let mut soak = Soak::new(dev, seed, names, activation);
    soak.depend_on_blocks(u32::try_from(dev.validators.len()).unwrap_or(u32::MAX));
    soak
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn ramp_config(args: &RampArgs) -> Config {
    Config {
        start_rate: args.start_rate,
        growth: args.factor.map_or(Growth::Add(args.step), Growth::Mul),
        step_blocks: args.step_blocks.max(1),
        steps: args.steps,
        max_rate: args.max_rate,
        block_time: args.block_time.max(1),
        stall_slots: args.stall_slots.max(1),
        pinned_blocks: args.pinned_blocks.max(1),
        max_limited_per_step: args.max_limited,
        max_refused_percent: args.max_refused_percent,
        max_failed_calls: args.max_failed_calls.max(1),
        wall_cap: Duration::from_secs(args.wall_cap_s),
        rss_cap: args.rss_cap_mb.map(|n| n.saturating_mul(MIB)),
        disk_cap: args.disk_cap_mb.map(|n| n.saturating_mul(MIB)),
        disk_floor: args.disk_floor_gb.map(|n| n.saturating_mul(GIB)),
        recover_blocks: args.recover_blocks,
        poll: Duration::from_millis(args.poll_ms.max(1)),
        hold_at_ceiling: args.hold_at_ceiling,
    }
}

/// `ramp`: offline it prints the plan of the steps and posts nothing; online it runs the ramp. The
/// exit code is 0 when the ramp stopped for a reason and the node recovered after the load, 1 when it
/// did not recover.
fn run_ramp(common: &Common<'_>, args: &RampArgs) -> Result<ExitCode> {
    let cfg = ramp_config(args);
    check_senders_of_mix(args.mix, args.senders)?;
    // The offer of the whole schedule, and the pay of every sender against its share of it (root mix).
    let planned: Option<u64> = if args.mix == RampMix::Root {
        let total = cfg.offered_total();
        rootmix::guard_budget(args.senders, total)?;
        Some(total)
    } else {
        None
    };
    let mode = mode_of(common)?;
    let Mode::Online { http } = mode else {
        let schedule = cfg.schedule();
        if schedule.is_empty() {
            return Err(Error(
                "the ramp has no step: check the start rate, the step and the maximum".to_owned(),
            ));
        }
        for (at, rate) in schedule.iter().enumerate() {
            println!(
                "ramp-plan\tstep {}\trate {rate:.2} tx/s\tper-block {:.1}\tblocks {}",
                at + 1,
                cfg.per_block(*rate),
                cfg.step_blocks
            );
        }
        println!("ramp-dry-run\t{} steps\tnothing was posted", schedule.len());
        return Ok(ExitCode::SUCCESS);
    };
    let dev = Devnet::load(common.dir)?;
    // Before any post: the node must answer a read of the load's first sender.
    let first = SoakCast::new(common.seed).senders.remove(0);
    if let Err(error) = account_state(&http, &dev.name, &first.address.to_text(dev.hrp())) {
        return Ok(unreachable(&error));
    }
    if let Some(total) = planned {
        println!(
            "ramp-budget\tsenders {}\tplanned {total} transactions\tbusiest sender may use {} ROOT of {} ROOT paid",
            args.senders,
            rootmix::busiest_use(args.senders, total) / crate::plan::ONE_ROOT,
            rootmix::PAY_ROOT
        );
    }
    let clock = SlotClock::read(common.dir, args.block_time)?;
    let names: Vec<String> = dev.validators.iter().take(VOTE_POOL).cloned().collect();
    let direct = Direct(http.clone());
    let peers: Vec<Direct> = args
        .peer_nodes
        .iter()
        .map(|node| {
            Direct(Http {
                node: *node,
                timeout: CALL_TIMEOUT,
            })
        })
        .collect();
    // With several relays: their names (the address texts, the first node's first) and the others'
    // transports.
    let spread: Option<(Vec<String>, Vec<Direct>)> = if common.spread.is_empty() {
        None
    } else {
        let names = std::iter::once(http.node)
            .chain(common.spread.iter().copied())
            .map(|node| node.to_string())
            .collect();
        let others = common
            .spread
            .iter()
            .map(|node| {
                Direct(Http {
                    node: *node,
                    timeout: CALL_TIMEOUT,
                })
            })
            .collect();
        Some((names, others))
    };
    let env = ProcEnv::new(
        args.watch.clone(),
        args.stop_file.clone(),
        args.disk_path.clone(),
    );
    let root = RootMix::with_senders(common.seed, args.senders)?;
    let mut source = RampSource {
        api: &direct,
        others: spread.as_ref().map_or_else(Vec::new, |(_, others)| {
            others.iter().map(|d| d as &(dyn Api + Sync)).collect()
        }),
        dev: &dev,
        soak: ramp_soak(&dev, common.seed, names, common.activation),
        clock,
        slot: common.slot,
        activation: common.activation,
        mix: args.mix,
        root,
        batches: 0,
        votes_on: false,
        counter: 0,
        seen: None,
    };
    let mut out = |line: &str| println!("{line}");
    let mut ramp = Ramp {
        api: &direct,
        peers: peers.iter().map(|p| p as &dyn Api).collect(),
        spread: spread.as_ref().map(|(names, others)| Spread {
            names: names.clone(),
            others: others.iter().map(|d| d as &dyn Api).collect(),
        }),
        network: &dev.name,
        env: &env,
        source: &mut source,
        cfg,
        out: &mut out,
    };
    let outcome = ramp.run()?;
    if let Some(path) = &args.json {
        let text = serde_json::to_string_pretty(&outcome.json()).map_err(fail("the outcome"))?;
        std::fs::write(path, text).map_err(fail(&format!("writing {}", path.display())))?;
    }
    Ok(if outcome.recovery.recovered() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_soak(common: &Common<'_>, args: &SoakArgs) -> Result<ExitCode> {
    let Mode::Online { http } = mode_of(common)? else {
        return Err(Error("soak-mix posts to a node: give --node".to_owned()));
    };
    let dev = Devnet::load(common.dir)?;
    let clock = SlotClock::read(common.dir, args.block_time)?;
    let names: Vec<String> = dev.validators.iter().take(VOTE_POOL).cloned().collect();
    let mut soak = Soak::new(&dev, common.seed, names, common.activation);
    let actors = soak.actors();
    let hrp = dev.hrp();
    let state_of = |address: &heartwood_primitives::Address| {
        account_state(&http, &dev.name, &address.to_text(hrp))
    };
    let mut last_tip: Option<u32> = None;
    let (mut blocks, mut posted, mut accepted) = (0_u64, 0_usize, 0_usize);
    let mut refusals: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut votes_on = false;
    while blocks < args.blocks {
        let tip = state_of(&actors[0])?.tip;
        if last_tip == Some(tip) {
            std::thread::sleep(Duration::from_millis(args.poll_ms));
            continue;
        }
        last_tip = Some(tip);
        let mut reads = Vec::with_capacity(actors.len());
        for address in &actors {
            let state = state_of(address)?;
            reads.push(Read {
                address: *address,
                nonce: state.nonce,
                mempool_nonce: state.mempool_nonce,
            });
        }
        if !votes_on && blocks % VOTE_CHECK_EVERY == 0 {
            votes_on = unattested(&http, &dev.name, soak.voted_names())?.is_empty();
            soak.set_votes(votes_on);
        }
        let tick = Tick {
            tip,
            slot: common.slot.unwrap_or_else(|| clock.slot_now()),
        };
        let batch = soak.batch(&dev, tick, &reads, args.per_block)?;
        let (mut ok, mut refused_now) = (0_usize, 0_usize);
        let mut at = 0;
        for chunk in batch.chunks(SUBMIT_LIMIT) {
            let bytes: Vec<Vec<u8>> = chunk
                .iter()
                .map(|(_, item)| item.tx.bytes().to_vec())
                .collect();
            let sent = submit(&http, &dev.name, &bytes)?;
            ok += sent.accepted.len();
            for (position, code) in &sent.invalid {
                refused_now += 1;
                *refusals.entry(code.clone()).or_default() += 1;
                if let Some((kind, item)) = chunk.get(*position) {
                    println!(
                        "refused\t{}\t{}\tnonce {}\t{code}",
                        kind.name(),
                        item.sender.to_text(hrp),
                        item.nonce
                    );
                }
            }
            for _ in &sent.excess {
                refused_now += 1;
                *refusals.entry("not_admitted".to_owned()).or_default() += 1;
            }
            at += chunk.len();
        }
        blocks += 1;
        posted += at;
        accepted += ok;
        let (locks, hashes) = soak.open();
        println!(
            "soak\ttip {tip}\tslot {}\tposted {at}\taccepted {ok}\trefused {refused_now}\topen {locks} locks {hashes} hash locks\tvotes {}",
            tick.slot,
            if votes_on { "on" } else { "off" }
        );
    }
    let average = if blocks == 0 {
        0.0
    } else {
        accepted as f64 / blocks as f64
    };
    let spread: Vec<String> = refusals.iter().map(|(c, n)| format!("{c} {n}")).collect();
    println!(
        "soak-summary\tblocks {blocks}\tposted {posted}\taccepted {accepted}\taverage {average:.1}\trefusals {}",
        if spread.is_empty() {
            "none".to_owned()
        } else {
            spread.join(", ")
        }
    );
    Ok(if average >= soak::MIN_PER_BLOCK as f64 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use clap::{Command, FromArgMatches};

    use super::*;

    fn parse(args: &[&str]) -> std::result::Result<MixCommand, clap::Error> {
        let command = MixCommand::augment_subcommands(Command::new("t"));
        let matches =
            command.try_get_matches_from(std::iter::once("t").chain(args.iter().copied()))?;
        MixCommand::from_arg_matches(&matches)
    }

    #[test]
    fn the_stages_the_recipes_name_are_commands() {
        let command = MixCommand::augment_subcommands(Command::new("t"));
        let names: Vec<&str> = command.get_subcommands().map(Command::get_name).collect();
        for stage in ladder::STAGES
            .iter()
            .chain(gen1::STAGES.iter())
            .chain(["soak-setup", "load-setup", "soak-mix", "ramp"].iter())
        {
            assert!(names.contains(stage), "{stage}: {names:?}");
        }
        assert_eq!(names.len(), 14);
    }

    #[test]
    fn the_arguments_are_read_as_documented() {
        assert!(parse(&["ladder-give"]).is_ok());
        assert!(parse(&["ladder-swap", "--lock-seed", "other"]).is_ok());
        assert!(parse(&["gen1-team-vote"]).is_err(), "the keys are needed");
        let lock =
            parse(&["gen1-team-lock", "--keys", "k", "--schedule", "s.json"]).expect("parses");
        assert!(matches!(lock, MixCommand::Gen1TeamLock(a) if a.funding_pool == "reserve"));
        let soak = parse(&["soak-mix"]).expect("parses");
        assert!(matches!(soak, MixCommand::SoakMix(a) if a.blocks == 265 && a.per_block == 24));
        assert!(parse(&["soak-mix", "--blocks", "x"]).is_err());
        let ramp = parse(&["ramp"]).expect("parses");
        assert!(
            matches!(&ramp, MixCommand::Ramp(a) if a.step_blocks == 20 && a.mix == RampMix::Soak && a.peer_nodes.is_empty())
        );
        assert!(
            parse(&["ramp", "--step", "2", "--factor", "1.5"]).is_err(),
            "one way to rise"
        );
        assert!(
            parse(&["ramp", "--disk-floor-gb", "25"]).is_err(),
            "the floor needs a path"
        );
        assert!(
            parse(&[
                "ramp",
                "--mix",
                "transfer",
                "--peer-node",
                "127.0.0.12:27669"
            ])
            .is_ok()
        );
        assert!(parse(&["load-setup"]).is_ok());
        let root = parse(&["ramp", "--mix", "root"]).expect("parses");
        assert!(matches!(&root, MixCommand::Ramp(a) if a.mix == RampMix::Root));
        assert_eq!(default_seed(&root), "stg-load");
        assert_eq!(
            default_seed(&parse(&["load-setup"]).expect("parses")),
            "stg-load"
        );
        assert_eq!(default_seed(&ramp), "txgen");
        assert!(parse(&["nothing"]).is_err());
    }

    #[test]
    fn the_senders_and_the_hold_are_read_as_documented() {
        assert!(
            matches!(parse(&["load-setup"]).expect("p"), MixCommand::LoadSetup(a) if a.senders == 12)
        );
        assert!(
            matches!(parse(&["load-setup", "--senders", "240"]).expect("p"), MixCommand::LoadSetup(a) if a.senders == 240)
        );
        for bad in ["11", "1025", "0", "x"] {
            assert!(parse(&["load-setup", "--senders", bad]).is_err(), "{bad}");
            assert!(
                parse(&["ramp", "--mix", "root", "--senders", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(parse(&["load-setup", "--senders", "12"]).is_ok());
        assert!(parse(&["load-setup", "--senders", "1024"]).is_ok());
        let ramp = parse(&[
            "ramp",
            "--mix",
            "root",
            "--senders",
            "240",
            "--hold-at-ceiling",
        ])
        .expect("p");
        assert!(
            matches!(&ramp, MixCommand::Ramp(a) if a.senders == 240 && a.hold_at_ceiling && a.mix == RampMix::Root)
        );
        let plain = parse(&["ramp"]).expect("p");
        assert!(matches!(&plain, MixCommand::Ramp(a) if a.senders == 12 && !a.hold_at_ceiling));
        assert!(
            check_senders_of_mix(RampMix::Soak, 240).is_err(),
            "--senders is for the root mix only"
        );
        assert!(check_senders_of_mix(RampMix::Soak, 12).is_ok());
        assert!(check_senders_of_mix(RampMix::Root, 240).is_ok());
    }

    /// A relay that knows only the transactions posted to it: its answer to an account read is its
    /// own pool count, as a node's is before gossip has brought it the others'.
    struct FakeRelay {
        pool: std::sync::Mutex<std::collections::HashMap<String, u64>>,
        read: std::sync::Mutex<Vec<String>>,
    }

    impl Api for FakeRelay {
        fn post(&self, route: &str, body: &str) -> Result<crate::api::Reply> {
            assert_eq!(route, "/account/details", "only the account reads are made");
            let request: Value = serde_json::from_str(body).expect("JSON");
            let address = request["account_identifier"]["address"]
                .as_str()
                .expect("an address")
                .to_owned();
            let count = self
                .pool
                .lock()
                .expect("lock")
                .get(&address)
                .copied()
                .unwrap_or(0);
            self.read.lock().expect("lock").push(address);
            Ok(crate::api::Reply {
                status: 200,
                body: serde_json::json!({ "block_identifier": { "index": 3 },
                    "nonce": 0, "mempool_nonce": count })
                .to_string(),
            })
        }
    }

    fn relay() -> FakeRelay {
        FakeRelay {
            pool: std::sync::Mutex::default(),
            read: std::sync::Mutex::default(),
        }
    }

    fn generated() -> Devnet {
        use heartwood_cli::network::generate;
        use heartwood_cli::{GenerateOptions, Profile};
        use heartwood_primitives::mldsa::selftest;
        selftest::run().expect("the verifier's self-test");
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "txgen-mixcli-relays-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let options = GenerateOptions {
            network: "devnet".into(),
            seed: "unused".into(),
            epoch: Some("2026-01-01T00:00:00Z".into()),
            profile: Profile::Devnet,
            hrp: None,
            ceremony_nonce: Some("5a".repeat(32)),
            token: None,
            symbol: None,
            explorer: None,
            out: dir.join("genesis"),
            chain_only: true,
            force: false,
            donation_validators: None,
            rounds_by_slot: true,
            fields_from: true,
            milestone_entries: Vec::new(),
        };
        generate(&options, &heartwood_kernel::SystemClock).expect("the chain is generated");
        let dev = Devnet::load(&dir).expect("the generator reads the devnet");
        let _ = std::fs::remove_dir_all(&dir);
        dev
    }

    /// A relay that takes `delay` to answer an account read, and keeps what it was asked.
    struct SlowRelay {
        delay: Duration,
        read: std::sync::Mutex<Vec<String>>,
    }

    impl Api for SlowRelay {
        fn post(&self, route: &str, body: &str) -> Result<crate::api::Reply> {
            assert_eq!(route, "/account/details", "only the account reads are made");
            let request: Value = serde_json::from_str(body).expect("JSON");
            let address = request["account_identifier"]["address"]
                .as_str()
                .expect("an address")
                .to_owned();
            std::thread::sleep(self.delay);
            self.read.lock().expect("lock").push(address);
            Ok(crate::api::Reply {
                status: 200,
                body: serde_json::json!({ "block_identifier": { "index": 3 },
                    "nonce": 7, "mempool_nonce": 9 })
                .to_string(),
            })
        }
    }

    #[test]
    fn the_sender_reads_are_made_in_parallel_and_come_back_in_order() {
        let dev = generated();
        let relays: Vec<SlowRelay> = (0..5)
            .map(|_| SlowRelay {
                delay: Duration::from_millis(20),
                read: std::sync::Mutex::default(),
            })
            .collect();
        let source = RampSource {
            api: &relays[0],
            others: relays[1..].iter().map(|r| r as &_).collect(),
            dev: &dev,
            soak: ramp_soak(&dev, "stg-load", Vec::new(), None),
            clock: SlotClock {
                epoch_unix: 0,
                block_time: 8,
            },
            slot: None,
            activation: None,
            mix: RampMix::Root,
            root: RootMix::with_senders("stg-load", 240).expect("senders"),
            batches: 0,
            votes_on: false,
            counter: 0,
            seen: None,
        };
        let actors = source.root.actors();
        let numbered: Vec<_> = actors.iter().copied().enumerate().collect();
        assert_eq!(numbered.len(), 240);
        let started = std::time::Instant::now();
        let reads = source.reads_of(&numbered).expect("the reads");
        let took = started.elapsed();
        eprintln!("240 reads over 5 relays at 20 ms each took {took:?}");
        assert!(
            took < Duration::from_millis(1500),
            "the reads took {took:?}; made one after another they take about 4.8 s"
        );
        assert_eq!(reads.len(), 240);
        for ((_, address), read) in numbered.iter().zip(&reads) {
            assert_eq!(read.address, *address, "the order is the input's");
            assert_eq!((read.nonce, read.mempool_nonce), (7, 9));
        }
        let hrp = dev.hrp();
        for (at, relay) in relays.iter().enumerate() {
            let read = relay.read.lock().expect("lock");
            assert_eq!(read.len(), 48, "relay {at} takes its share");
            for text in read.iter() {
                let number = actors
                    .iter()
                    .position(|a| a.to_text(hrp) == *text)
                    .expect("a sender");
                assert_eq!(relay_of(number, 5), at, "sender {number} read at {at}");
            }
        }
    }

    #[test]
    fn the_root_mix_reads_each_sender_from_the_relay_it_posts_to() {
        use heartwood_crypto::transactions::Transaction;
        use heartwood_crypto::transactions::types::Operation;
        let dev = generated();
        let relays = [relay(), relay(), relay()];
        let mut source = RampSource {
            api: &relays[0],
            others: vec![&relays[1], &relays[2]],
            dev: &dev,
            soak: ramp_soak(&dev, "stg-load", Vec::new(), None),
            clock: SlotClock {
                epoch_unix: 0,
                block_time: 8,
            },
            slot: None,
            activation: None,
            mix: RampMix::Root,
            root: RootMix::with_senders("stg-load", 24).expect("senders"),
            batches: 0,
            votes_on: false,
            counter: 0,
            seen: None,
        };
        let actors = source.root.actors();
        let hrp = dev.hrp();
        let rules = crate::make::tx_rules(dev.params_in_force(2, None));
        let mut taken: std::collections::HashMap<(usize, heartwood_primitives::Address), u64> =
            std::collections::HashMap::new();
        for tip in 1..=4 {
            for made in source.batch(tip, 20).expect("a batch") {
                let relay_at = relay_of(made.sender, relays.len());
                let tx = Transaction::<Operation>::decode(&made.bytes, &rules).expect("decodes");
                let nonce = tx.unsigned().nonce;
                let sender = actors[made.sender];
                assert_eq!(tx.unsigned().sender, *sender.as_bytes());
                // The relay's count is what the transaction is made from: no nonce twice, none
                // skipped, at the relay the transaction goes to.
                let count = taken.entry((relay_at, sender)).or_insert(0);
                assert_eq!(
                    nonce,
                    *count + 1,
                    "sender {} at relay {relay_at}",
                    made.sender
                );
                *count += 1;
                *relays[relay_at]
                    .pool
                    .lock()
                    .expect("lock")
                    .entry(sender.to_text(hrp))
                    .or_insert(0) += 1;
            }
        }
        assert!(taken.len() > 12, "the senders are spread over the relays");
        for (at, relay) in relays.iter().enumerate() {
            let read = relay.read.lock().expect("lock");
            assert!(!read.is_empty(), "relay {at} is read");
            for text in read.iter() {
                let number = actors
                    .iter()
                    .position(|a| a.to_text(hrp) == *text)
                    .expect("a sender");
                assert_eq!(
                    relay_of(number, relays.len()),
                    at,
                    "sender {number} read at {at}"
                );
            }
        }
    }
}
