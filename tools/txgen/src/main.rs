//! `heartwood-txgen`: the command line of the transaction generator (see the library's docs).
//!
//! Every command reads the devnet's directory (`--dir`), acts as the devnet's accounts, and posts
//! to the API at `--node`. With `--offline` nothing is posted: the transactions are only made, as
//! for a chain at height `--tip`, and printed, so that two runs can be compared.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use heartwood_primitives::hex;
use heartwood_txgen::api::{Http, account_state, lowest_seated_weight};
use heartwood_txgen::assets;
use heartwood_txgen::devnet::Devnet;
use heartwood_txgen::edge::{self, Edge};
use heartwood_txgen::locks;
use heartwood_txgen::mixcli::{self, MixCommand};
use heartwood_txgen::pause;
use heartwood_txgen::plan::{self, Cast, Planned, Stage};
use heartwood_txgen::pool;
use heartwood_txgen::run::{AttestWait, Runner};
use heartwood_txgen::seatless::{self, Seatless};
use heartwood_txgen::stages::{self, WeightPhase};
use heartwood_txgen::swaps;
use heartwood_txgen::{Error, Result};

/// How long each step of a call to the node may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// The polls before a stage is given up: five minutes.
const CONFIRM_POLLS: u32 = 150;

#[derive(Debug, Parser)]
#[command(
    name = "heartwood-txgen",
    about = "Transactions of the IceRoot operations for a devnet (test-only; DEVNET ONLY)"
)]
struct Cli {
    /// The devnet's directory.
    #[arg(long, default_value = "devnet")]
    dir: PathBuf,
    /// The API of the node to post to, such as 127.0.0.11:27669. For `ramp` it may be given more
    /// than once (or as a comma-separated list): the first is read from, and each sending account
    /// is assigned one relay for the whole ramp (its number modulo the relay count), so that an
    /// account's nonces all reach the same relay while the load spreads over every relay and no
    /// relay's rate limit is raised. Every other command takes one.
    #[arg(long, required_unless_present = "offline", value_delimiter = ',')]
    node: Vec<SocketAddr>,
    /// Make the transactions and post nothing, as if the tip were --tip.
    #[arg(long, requires = "tip", conflicts_with = "node")]
    offline: bool,
    /// The tip of an offline run.
    #[arg(long)]
    tip: Option<u32>,
    /// The seed of everything the generator chooses (`txgen`; `stg-load` for `load-setup` and for
    /// `ramp --mix root`, the load of the stage runs).
    #[arg(long)]
    seed: Option<String>,
    /// Print the bytes of each transaction too.
    #[arg(long)]
    hex: bool,
    /// The block at which the asset release takes effect, as the caller read it from the chain:
    /// the stages of the asset release build the blocks before it under the values before it.
    #[arg(long, global = true)]
    activation: Option<u32>,
    /// The slot of the block after the tip, as the caller read it from the chain: the unlock slots
    /// of the lock stages are spread from it (the tip's height when none is given).
    #[arg(long, global = true)]
    slot: Option<u32>,
    /// The expiry height of a hash lock, or of the offers of the swap stages that are not expired.
    #[arg(long, global = true)]
    expiry: Option<u32>,
    /// The asset of a lock stage: `root`, or 64 hexadecimal digits (ROOT when none).
    #[arg(long, global = true)]
    asset: Option<String>,
    /// An escrow id a lock stage acts on (64 hexadecimal digits); repeat for several.
    #[arg(long = "lock", global = true)]
    locks: Vec<String>,
    /// The secret of a hash-locked claim (64 hexadecimal digits).
    #[arg(long, global = true)]
    secret: Option<String>,
    /// The refusal a claim, refund or hash-lock stage expects of the node; without it the stage
    /// is confirmed.
    #[arg(long, global = true)]
    refused: Option<String>,
    /// The swaps of `swap-pool-flood`, each by a taker of its own (and the number of takers
    /// `swap-pool-setup` pays).
    #[arg(long, global = true, default_value_t = pool::FLOOD_COUNT)]
    count: u32,
    /// A pool stage that only posts: its awaited phases are left out, so that the caller can read
    /// the nodes' pools between the post and the wait (`--wait-only` is the wait).
    #[arg(long, global = true, conflicts_with = "wait_only")]
    post_only: bool,
    /// A pool stage that only waits, for either of the swaps it posts (its pending phases) to be
    /// in a block, and posts nothing.
    #[arg(long, global = true)]
    wait_only: bool,
    /// The name an `htlc-lock` gives its lock and secret.
    #[arg(long, global = true, default_value = "a")]
    label: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Pay the test wallets from the first genesis account.
    Fund,
    /// Seeded traffic of every operation.
    Traffic {
        /// Rounds of recurring transfers, burns and votes after the first stages.
        #[arg(long, default_value_t = 3)]
        rounds: u32,
    },
    /// Well-formed transactions the rules refuse, with the refusal each expects.
    Negative,
    /// A ROOT burn of exactly the minimum at the fee floor, confirmed; a burn below it, refused.
    BurnEdge,
    /// Votes of the fewest and of the most entries and a withdrawal, confirmed; an identical vote
    /// and a vote from a validator account, refused.
    VotesEdge,
    /// A name, a claim into a fresh account and a validator, confirmed; a claim of a validator's
    /// name, a reserved and a banned name and a claim into a used account, refused.
    NamesEdge,
    /// A vote, a registration and a resignation, confirmed; a registration by the voting account
    /// and a revoke before its delay, refused.
    RegistrationEdge,
    /// A transfer to one recipient and a transfer to 256, each with a memo, confirmed.
    Wide,
    /// With `--phase above`: pay the first payer over the supply threshold of the vote weight
    /// rule and have it vote for the first genesis validators; with `--phase below`: send the
    /// payment away again. Confirmed.
    Weight {
        /// Which half.
        #[arg(long, value_enum)]
        phase: PhaseArg,
    },
    /// A voter and a candidate funded, the candidate registered; a vote for the candidate (no
    /// node attests it), refused as validator_offline; a vote for genesis validators, confirmed.
    OfflineVote,
    /// Offline: derive the two seatless validators' consensus keys from the seed and append them to
    /// the key file of node `--to-node`, before its forger starts.
    SeatlessKeys {
        /// The node whose forger holds the keys (`node<N>/config/validators.json`).
        #[arg(long)]
        to_node: u8,
    },
    /// The first genesis account pays the two seatless validators; each registers. Confirmed.
    SeatlessRegister,
    /// The first genesis account pays a voter; the voter votes for the second seatless validator
    /// and the first genesis validators, with a weight that outweighs the lowest seated
    /// validator's (read from the node's `/round/validators`). Confirmed.
    SeatlessVote,
    /// Round 1, before a pause: pay two validator candidates, register the second, then have the
    /// first genesis validator resign temporarily. Confirmed.
    PausePrepare,
    /// During a pause: the validator `pause-prepare` registered updates its node key. Confirmed.
    PauseValidatorUpdate,
    /// During a pause: the account `pause-prepare` paid registers as a validator. Confirmed.
    PauseValidatorRegister,
    /// During a pause: the second genesis validator resigns temporarily. Confirmed.
    PauseValidatorResign,
    /// During a pause: the validator that resigned in `pause-prepare` revokes; the revoke delay has
    /// not passed, so the rules refuse it as revoke_too_early (not as paused).
    PauseValidatorRevoke,
    /// Pay the cast and register its multisig account (round 1, before the asset release).
    AssetSetup,
    /// A creation and a transfer of an asset id, built for the activation block and posted before
    /// it: each refused. Needs `--activation`.
    AssetEarly,
    /// A creation with no list and a creation with a 256-entry list. Confirmed.
    AssetCreate,
    /// Two transfers of 256 recipients and one of 12 of the first asset. Confirmed.
    AssetDistribute,
    /// A burn of part of the first asset's supply. Confirmed.
    AssetBurn,
    /// A metadata update, confirmed; the identical update, refused.
    AssetMetadata,
    /// Propose, replace the proposal, accept by the multisig's two keys, renounce: confirmed; an
    /// update after the renounce, refused.
    AssetAuthority,
    /// An exit with a 64-byte memo, confirmed; an exit of ROOT, a transfer of an unregistered id
    /// and an exit above the balance, refused.
    AssetExit,
    /// After the exit stage: the second asset's holder proposes its authority and cancels its own
    /// proposal, confirmed; the proposed account's acceptance, refused. Not part of the default runs.
    AssetCancel,
    /// The seven bodies the first milestone's scenarios name as refused at decode, asked of the
    /// production body readers; posts nothing.
    AssetBuilderRefusals,
    /// Pay the lock cast and register its multisig account.
    LockSetup,
    /// A 16-entry time-locked transfer from the multisig account to itself and a 256-entry one.
    LockCreate,
    /// An entry below the minimum and an unlock slot in the past, refused.
    LockRefusals,
    /// The voter over the vote threshold votes.
    LockVote,
    /// The voter locks the ROOT that takes it under the threshold.
    LockWeight,
    /// The third party claims the `--lock` entries of `--asset`.
    LockClaim,
    /// During a pause: a transfer and a claim of the `--lock` entry, each refused as paused.
    LockPauseProbe,
    /// One entry that unlocks two slots after `--slot`: admitted by the pool, left out of the
    /// block two slots later.
    LockNear,
    /// Two transfers of three equal entries each, the second with the body of the first: six ids.
    LockEqual,
    /// A 256-entry transfer that pays the floor of 1 entry, of 255 entries and one unit under its own,
    /// each refused, then its own floor, confirmed.
    LockFee,
    /// Thirty-two one-entry transfers at the floor, with the bytes and the fee of an entry told.
    LockSpam,
    /// The sender locks 500 base units of `--asset` to the third party until `--expiry`.
    HtlcLock,
    /// The third party claims the `--lock` of `--asset` with `--secret`.
    HtlcClaim,
    /// The sender refunds the `--lock` of `--asset`.
    HtlcRefund,
    /// Pay the swap cast, register its multisig maker, make and give the asset.
    SwapSetup,
    /// The maker's offer, taken.
    SwapTake,
    /// The same offer again: refused.
    SwapRepeat,
    /// An offer, the maker's own transaction, and the offer refused.
    SwapCancelled,
    /// An offer past its expiry: refused.
    SwapExpired,
    /// A maker with no key on chain, whose offer carries its key: taken.
    SwapCarriedKey,
    /// A 2-of-3 multisig maker: taken.
    SwapMultisigMaker,
    /// An offer signed for another chain id: refused.
    SwapOtherChain,
    /// An offer taken, then the maker's own transaction with the nonce `N + 2`.
    SwapMakerNext,
    /// The pool cases: pay the cast, make and give the asset, put the makers' keys on chain.
    SwapPoolSetup,
    /// A swap pending, then the maker's own transaction: the swap is evicted.
    SwapPoolEvict,
    /// Two takers race for one offer: one admitted, one refused.
    SwapPoolRace,
    /// A swap pending, then a swap of the same offer that pays more: it replaces the first.
    SwapPoolReplace,
    /// `--count` swaps of one maker's offers: one admitted, the rest refused.
    SwapPoolFlood,
    /// A reserving taker invalidates its own swap ten times; a second taker's swap is forged.
    SwapPoolGriefing,
    /// One cycle of the gentle activity generator of a public devnet: a small batch of real
    /// transactions of the genesis accounts, a state file that resumes the next call.
    Activity(heartwood_txgen::activity::ActivityArgs),
    /// The stage runs of the asset release: the ladder, the first-generation rehearsal and the soak.
    #[command(flatten)]
    Mix(MixCommand),
}

impl Command {
    /// The asset stage the command is, when it is one that builds transactions.
    fn asset_stage(&self) -> Option<&'static str> {
        Some(match self {
            Command::AssetSetup => "asset-setup",
            Command::AssetEarly => "asset-early",
            Command::AssetCreate => "asset-create",
            Command::AssetDistribute => "asset-distribute",
            Command::AssetBurn => "asset-burn",
            Command::AssetMetadata => "asset-metadata",
            Command::AssetAuthority => "asset-authority",
            Command::AssetExit => "asset-exit",
            Command::AssetCancel => "asset-cancel",
            _ => return None,
        })
    }

    /// The stage of the lock sequence or of the single-action lock commands, with whether it is
    /// one of the sequence.
    fn lock_stage(&self) -> Option<(&'static str, bool)> {
        Some(match self {
            Command::LockSetup => ("lock-setup", true),
            Command::LockCreate => ("lock-create", true),
            Command::LockRefusals => ("lock-refusals", true),
            Command::LockVote => ("lock-vote", true),
            Command::LockWeight => ("lock-weight", true),
            Command::LockClaim => ("lock-claim", false),
            Command::LockPauseProbe => ("lock-pause-probe", false),
            Command::LockNear => ("lock-near", false),
            Command::LockEqual => ("lock-equal", false),
            Command::LockFee => ("lock-fee", false),
            Command::LockSpam => ("lock-spam", false),
            Command::HtlcLock => ("htlc-lock", false),
            Command::HtlcClaim => ("htlc-claim", false),
            Command::HtlcRefund => ("htlc-refund", false),
            _ => return None,
        })
    }

    /// The stage of the pool cases of the swaps.
    fn pool_stage(&self) -> Option<&'static str> {
        Some(match self {
            Command::SwapPoolSetup => "swap-pool-setup",
            Command::SwapPoolEvict => "swap-pool-evict",
            Command::SwapPoolRace => "swap-pool-race",
            Command::SwapPoolReplace => "swap-pool-replace",
            Command::SwapPoolFlood => "swap-pool-flood",
            Command::SwapPoolGriefing => "swap-pool-griefing",
            _ => return None,
        })
    }

    /// The stage of the swap sequence.
    fn swap_stage(&self) -> Option<&'static str> {
        Some(match self {
            Command::SwapSetup => "swap-setup",
            Command::SwapTake => "swap-take",
            Command::SwapRepeat => "swap-repeat",
            Command::SwapCancelled => "swap-cancelled",
            Command::SwapExpired => "swap-expired",
            Command::SwapCarriedKey => "swap-carried-key",
            Command::SwapMultisigMaker => "swap-multisig-maker",
            Command::SwapOtherChain => "swap-other-chain",
            Command::SwapMakerNext => "swap-maker-next",
            _ => return None,
        })
    }
}

/// The two halves of the `weight` stage, as the command line spells them.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum PhaseArg {
    Above,
    Below,
}

impl From<PhaseArg> for WeightPhase {
    fn from(phase: PhaseArg) -> WeightPhase {
        match phase {
            PhaseArg::Above => WeightPhase::Above,
            PhaseArg::Below => WeightPhase::Below,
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

fn print_stage(dev: &Devnet, stage: &Stage, bytes: bool) {
    for item in &stage.items {
        println!(
            "{}",
            line(stage.name, item, &item.sender.to_text(dev.hrp()), bytes)
        );
    }
}

/// Where the commands get the tip and the nonce of the source account, and how they send.
enum Mode {
    Offline { tip: u32 },
    Online { http: Http },
}

/// The line that tells what a stage that votes waited for: the stage, the validators it names,
/// how many of them the node showed no attestation for at first and which, how many times the node
/// was asked again and how long that took.
fn waited_line(wait: &AttestWait) -> String {
    format!(
        "waited\t{}\t{} named\t{} without an attestation at first\t{} asks again\t{} ms\t{}",
        wait.stage,
        wait.named,
        wait.missing_first.len(),
        wait.polls,
        wait.elapsed.as_millis(),
        wait.missing_first.join(","),
    )
}

/// The runner over the node at `http`.
fn runner<'a>(
    http: &'a Http,
    dev: &'a Devnet,
    pause: &'a dyn Fn(Duration),
    report: &'a dyn Fn(&Planned, &str),
    waited: &'a dyn Fn(&AttestWait),
) -> Runner<'a> {
    Runner {
        api: http,
        network: &dev.name,
        pause,
        polls: CONFIRM_POLLS,
        report,
        waited,
    }
}

fn run(cli: &Cli) -> Result<ExitCode> {
    let seed = cli.seed.clone().unwrap_or_else(|| match &cli.command {
        Command::Mix(mix) => mixcli::default_seed(mix).to_owned(),
        _ => "txgen".to_owned(),
    });
    let spreads = matches!(&cli.command, Command::Mix(MixCommand::Ramp(_)));
    if cli.node.len() > 1 && !spreads {
        return Err(Error(
            "several --node are for ramp only: give one node".to_owned(),
        ));
    }
    if let Command::Mix(mix) = &cli.command {
        let common = mixcli::Common {
            dir: &cli.dir,
            node: cli.node.first().copied(),
            spread: cli.node.get(1..).unwrap_or_default(),
            tip: cli.tip,
            seed: &seed,
            hex: cli.hex,
            activation: cli.activation,
            slot: cli.slot,
            expiry: cli.expiry,
            asset: cli.asset.as_deref(),
            locks: &cli.locks,
        };
        return mixcli::run(&common, mix);
    }
    if let Command::Activity(args) = &cli.command {
        return heartwood_txgen::activity::run(&cli.dir, cli.node.first().copied(), &seed, args);
    }
    if matches!(cli.command, Command::AssetBuilderRefusals) {
        return builder_refusals(&seed);
    }
    let dev = Devnet::load(&cli.dir)?;
    let cast = Cast::new(&seed)?;
    let mode = match (cli.node.first().copied(), cli.tip) {
        (Some(node), _) => Mode::Online {
            http: Http {
                node,
                timeout: CALL_TIMEOUT,
            },
        },
        (None, Some(tip)) => Mode::Offline { tip },
        (None, None) => return Err(Error("give --node, or --offline with --tip".to_owned())),
    };
    let source = dev
        .accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))?;
    let source_text = source.address.to_text(dev.hrp());
    // The tip, and the confirmed nonce of the source account.
    let (tip, source_nonce) = match &mode {
        Mode::Offline { tip } => (*tip, 0),
        Mode::Online { http } => {
            let state = account_state(http, &dev.name, &source_text)?;
            (state.tip, state.mempool_nonce)
        }
    };
    let report =
        |item: &Planned, sender: &str| println!("{}", line("posted", item, sender, cli.hex));
    let pause = |time: Duration| std::thread::sleep(time);
    let waited = |wait: &AttestWait| println!("{}", waited_line(wait));
    let online = |http| runner(http, &dev, &pause, &report, &waited);
    if let Some(name) = cli.command.asset_stage() {
        let ctx = assets::Ctx {
            dev: &dev,
            cast: &cast,
            seed: &seed,
            tip,
            activation: cli.activation,
            source_nonce,
        };
        let staged = assets::stage(name, &ctx)?;
        let code = edge_stage(&mode, &dev, &cast, &staged.edge, cli, name == "asset-setup")?;
        if code == ExitCode::SUCCESS {
            staged.facts.iter().for_each(|f| println!("{}", f.line()));
        }
        return Ok(code);
    }
    if let Some(name) = cli.command.pool_stage() {
        let ctx = assets::Ctx {
            dev: &dev,
            cast: &cast,
            seed: &seed,
            tip,
            activation: cli.activation,
            source_nonce,
        };
        let staged = pool::stage(name, &ctx, cli.expiry, cli.count)?;
        let mut edge = staged.edge;
        if cli.wait_only {
            return wait_for_either(&mode, &dev, &edge);
        }
        if cli.post_only {
            edge.phases.retain(|p| !matches!(p, edge::Phase::Await(..)));
        }
        let code = edge_stage(&mode, &dev, &cast, &edge, cli, false)?;
        if code == ExitCode::SUCCESS {
            staged.facts.iter().for_each(|f| println!("{}", f.line()));
        }
        return Ok(code);
    }
    if let Some(name) = cli.command.swap_stage() {
        let ctx = assets::Ctx {
            dev: &dev,
            cast: &cast,
            seed: &seed,
            tip,
            activation: cli.activation,
            source_nonce,
        };
        let staged = swaps::stage(name, &ctx, cli.expiry)?;
        let code = edge_stage(&mode, &dev, &cast, &staged.edge, cli, false)?;
        if code == ExitCode::SUCCESS {
            staged.facts.iter().for_each(|f| println!("{}", f.line()));
        }
        return Ok(code);
    }
    if let Some((name, in_sequence)) = cli.command.lock_stage() {
        let ctx = assets::Ctx {
            dev: &dev,
            cast: &cast,
            seed: &seed,
            tip,
            activation: cli.activation,
            source_nonce,
        };
        let staged = if in_sequence {
            locks::stage(name, &ctx, cli.slot)?
        } else {
            let lock_cast = locks::LockCast::new(&seed);
            let poster = lock_cast.poster(name);
            let nonce = match &mode {
                Mode::Offline { .. } => 0,
                Mode::Online { http } => {
                    account_state(http, &dev.name, &poster.address.to_text(dev.hrp()))?
                        .mempool_nonce
                }
            };
            let refused = cli.refused.as_deref().map(locks::code_of).transpose()?;
            let act = locks::Act {
                ctx: &ctx,
                nonce,
                refused,
            };
            let asset = locks::asset_of(cli.asset.as_deref().unwrap_or("root"))?;
            let ids = locks::escrow_ids(&cli.locks)?;
            let first = || {
                ids.first()
                    .copied()
                    .ok_or_else(|| Error(format!("{name} needs a --lock")))
            };
            match name {
                "lock-claim" => locks::claim(&act, asset, &ids)?,
                "lock-pause-probe" => locks::pause_probe(&ctx, nonce, first()?)?,
                "lock-near" => {
                    let slot = cli
                        .slot
                        .ok_or_else(|| Error("lock-near needs --slot".to_owned()))?;
                    locks::near(&act, slot)?
                }
                "lock-equal" | "lock-fee" | "lock-spam" => {
                    let slot = cli
                        .slot
                        .ok_or_else(|| Error(format!("{name} needs --slot")))?;
                    match name {
                        "lock-equal" => locks::equal(&act, slot)?,
                        "lock-fee" => locks::wide_fee(&act, slot)?,
                        _ => locks::spam(&act, slot)?,
                    }
                }
                "htlc-lock" => {
                    let expiry = match cli.expiry {
                        Some(expiry) => expiry,
                        None => locks::least_expiry(&dev, ctx.height(), cli.activation)?,
                    };
                    locks::htlc_lock(&act, &cli.label, asset, expiry)?
                }
                "htlc-claim" => {
                    let secret = cli
                        .secret
                        .as_deref()
                        .ok_or_else(|| Error("htlc-claim needs a --secret".to_owned()))?;
                    let secret = heartwood_primitives::hex::decode_array::<32>(secret)
                        .map_err(|_| Error("the secret is 64 hexadecimal digits".to_owned()))?;
                    locks::htlc_claim(&act, asset, first()?, secret)?
                }
                _ => locks::htlc_refund(&act, asset, first()?)?,
            }
        };
        let code = edge_stage(&mode, &dev, &cast, &staged.edge, cli, false)?;
        if code == ExitCode::SUCCESS {
            staged.facts.iter().for_each(|f| println!("{}", f.line()));
        }
        return Ok(code);
    }
    match &cli.command {
        Command::Fund => {
            let stage = plan::fund(&dev, &cast, tip, source_nonce)?;
            match &mode {
                Mode::Offline { .. } => print_stage(&dev, &stage, cli.hex),
                Mode::Online { http } => {
                    let runner = online(http);
                    let done = runner.post(&dev, &stage)?;
                    check(&done.refused, None)?;
                    runner.confirm(&dev, &stage)?;
                }
            }
        }
        Command::Traffic { rounds } => {
            let stages = plan::traffic(&dev, &cast, &seed, tip, *rounds)?;
            match &mode {
                Mode::Offline { .. } => stages.iter().for_each(|s| print_stage(&dev, s, cli.hex)),
                Mode::Online { http } => {
                    let runner = online(http);
                    runner.check_fresh(&dev, &cast, 0)?;
                    for stage in &stages {
                        let done = runner.post(&dev, stage)?;
                        check(&done.refused, Some(stage.name))?;
                        runner.confirm(&dev, stage)?;
                    }
                }
            }
        }
        Command::Negative => {
            let stage = plan::negative(&dev, &cast, tip)?;
            match &mode {
                Mode::Offline { .. } => print_stage(&dev, &stage, cli.hex),
                Mode::Online { http } => return negative(&online(http), &dev, &stage),
            }
        }
        Command::BurnEdge => {
            let plan = edge::burn_edge(&dev, &cast, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::VotesEdge => {
            let plan = edge::votes_edge(&dev, &cast, &seed, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::NamesEdge => {
            let plan = edge::names_edge(&dev, &cast, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::RegistrationEdge => {
            let plan = edge::registration_edge(&dev, &cast, &seed, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::Wide => {
            let plan = stages::wide(&dev, &cast, &seed, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::Weight { phase } => {
            let plan = stages::weight(&dev, &cast, &seed, tip, source_nonce, (*phase).into())?;
            // The second half runs after the first: the payer has used its first nonce.
            let fresh = matches!(phase, PhaseArg::Above);
            return edge_stage(&mode, &dev, &cast, &plan, cli, fresh);
        }
        Command::OfflineVote => {
            let plan = stages::offline_vote(&dev, &cast, &seed, tip, source_nonce)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, true);
        }
        Command::SeatlessKeys { to_node } => {
            let seatless = Seatless::new(&seed)?;
            let path = seatless::keys_path(&cli.dir, *to_node);
            let added = seatless::append_keys(&path, &seatless, &dev)?;
            println!(
                "seatless-keys\tnode {to_node}\t{added} added\t{}\t{}",
                path.display(),
                seatless
                    .validators
                    .iter()
                    .map(|v| format!("{} {}", v.name, v.account.address.to_text(dev.hrp())))
                    .collect::<Vec<_>>()
                    .join("\t")
            );
        }
        Command::SeatlessRegister => {
            let seatless = Seatless::new(&seed)?;
            let plan = seatless::register(&dev, &seatless, tip, source_nonce)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::SeatlessVote => {
            let seatless = Seatless::new(&seed)?;
            let lowest = match &mode {
                Mode::Offline { .. } => 0,
                Mode::Online { http } => lowest_seated_weight(http, &dev.name)?,
            };
            let plan = seatless::vote(&dev, &seatless, tip, source_nonce, lowest)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::PausePrepare => {
            let plan = pause::prepare(&dev, &cast, tip, source_nonce)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::PauseValidatorUpdate => {
            let plan = pause::validator_update(&dev, &cast, &seed, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::PauseValidatorRegister => {
            let plan = pause::validator_register(&dev, &cast, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::PauseValidatorResign => {
            let plan = pause::validator_resign(&dev, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        Command::PauseValidatorRevoke => {
            let plan = pause::validator_revoke(&dev, tip)?;
            return edge_stage(&mode, &dev, &cast, &plan, cli, false);
        }
        _ => return Err(Error("a stage with no command".to_owned())),
    }
    Ok(ExitCode::SUCCESS)
}

/// Print an edge stage (offline) or run it against the node: the cast must be fresh when `fresh`
/// (a stage that continues an earlier call of the same seed says it is not), and the exit code is
/// 0 only when every refusal was the one expected.
fn edge_stage(
    mode: &Mode,
    dev: &Devnet,
    cast: &Cast,
    plan: &Edge,
    cli: &Cli,
    fresh: bool,
) -> Result<ExitCode> {
    match mode {
        Mode::Offline { .. } => {
            plan.phases
                .iter()
                .filter(|phase| phase.posts())
                .for_each(|phase| print_stage(dev, phase.stage(), cli.hex));
            Ok(ExitCode::SUCCESS)
        }
        Mode::Online { http } => {
            let report = |item: &Planned, sender: &str| {
                println!("{}", line("posted", item, sender, cli.hex));
            };
            let pause = |time: Duration| std::thread::sleep(time);
            let waited = |wait: &AttestWait| println!("{}", waited_line(wait));
            let runner = runner(http, dev, &pause, &report, &waited);
            if fresh {
                runner.check_fresh(dev, cast, 0)?;
            }
            let (verdicts, measures) = runner.edge_measured(dev, plan)?;
            // The blocks each awaited phase took, as a fact the run reads.
            for (phase, blocks) in &measures {
                println!("fact\tmeasured\t{phase}\t{blocks}");
            }
            print_verdicts(&verdicts)
        }
    }
}

/// The wait of a pool stage run with `--wait-only`: until a sender of one of the swaps the stage
/// posts (its pending phases) has the nonce of its swap, that is until either swap is in a block.
/// Prints `fact mined <stage> <index>` for the one that was.
fn wait_for_either(mode: &Mode, dev: &Devnet, edge: &Edge) -> Result<ExitCode> {
    let Mode::Online { http } = mode else {
        return Ok(ExitCode::SUCCESS);
    };
    let items: Vec<Planned> = edge
        .phases
        .iter()
        .filter(|p| matches!(p, edge::Phase::Pending(_)))
        .flat_map(|p| p.stage().items.clone())
        .collect();
    let pause = |time: Duration| std::thread::sleep(time);
    let report = |_: &Planned, _: &str| {};
    let waited = |_: &AttestWait| {};
    let runner = runner(http, dev, &pause, &report, &waited);
    let mined = runner.confirm_any(dev, &items, CONFIRM_POLLS)?;
    println!("fact\tmined\t{}\t{mined}", edge.name);
    Ok(ExitCode::SUCCESS)
}

/// `asset-builder-refusals`: one line per case, and the exit code 0 when the readers answered every
/// case as the specification says. Nothing is posted.
fn builder_refusals(seed: &str) -> Result<ExitCode> {
    let cases = assets::builder_refusals(seed);
    for case in &cases {
        let word = if case.agrees() { "ok" } else { "MISMATCH" };
        println!(
            "asset-builder-refusals\t{}\texpected {:?}\tgot {:?}\t{word}",
            case.name, case.expected, case.got
        );
    }
    let all = cases.iter().all(assets::BuilderCase::agrees);
    Ok(if all {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// An error when the node refused a transaction of a plan that it should have admitted.
fn check(refused: &[(usize, String)], stage: Option<&str>) -> Result<()> {
    match refused.first() {
        None => Ok(()),
        Some((at, code)) => Err(Error(format!(
            "the node refused transaction {at}{} with {code}",
            stage.map_or(String::new(), |name| format!(" of stage {name}"))
        ))),
    }
}

/// Post the negative set and compare each refusal with the one expected.
fn negative(runner: &Runner<'_>, dev: &Devnet, stage: &Stage) -> Result<ExitCode> {
    print_verdicts(&runner.negative(dev, stage)?)
}

/// One line per verdict, and the exit code: 0 when every refusal was the one expected.
fn print_verdicts(verdicts: &[heartwood_txgen::run::Verdict]) -> Result<ExitCode> {
    for (at, verdict) in verdicts.iter().enumerate() {
        let (expected, got) = (verdict.expected, &verdict.got);
        let word = if verdict.agrees() { "ok" } else { "MISMATCH" };
        println!(
            "{at}\t{}\texpected {expected:?}\tgot {got:?}\t{word}",
            verdict.operation
        );
    }
    let all = verdicts.iter().all(heartwood_txgen::run::Verdict::agrees);
    Ok(if all {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_edge_stages_the_live_runs_call_are_commands() {
        let command = Cli::command();
        let names: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        for stage in [
            "burn-edge",
            "votes-edge",
            "names-edge",
            "registration-edge",
            "wide",
            "weight",
            "offline-vote",
            "seatless-keys",
            "seatless-register",
            "seatless-vote",
            "pause-prepare",
            "pause-validator-update",
            "pause-validator-register",
            "pause-validator-resign",
            "pause-validator-revoke",
            "asset-setup",
            "asset-early",
            "asset-create",
            "asset-distribute",
            "asset-burn",
            "asset-metadata",
            "asset-authority",
            "asset-exit",
            "asset-cancel",
            "asset-builder-refusals",
            "lock-setup",
            "lock-create",
            "lock-refusals",
            "lock-vote",
            "lock-weight",
            "lock-claim",
            "lock-pause-probe",
            "lock-near",
            "lock-equal",
            "lock-fee",
            "lock-spam",
            "htlc-lock",
            "htlc-claim",
            "htlc-refund",
            "swap-setup",
            "swap-take",
            "swap-repeat",
            "swap-cancelled",
            "swap-expired",
            "swap-carried-key",
            "swap-multisig-maker",
            "swap-other-chain",
            "swap-maker-next",
            "swap-pool-setup",
            "swap-pool-evict",
            "swap-pool-race",
            "swap-pool-replace",
            "swap-pool-flood",
            "swap-pool-griefing",
        ] {
            assert!(names.contains(&stage), "{stage}: {names:?}");
        }
    }

    #[test]
    fn the_wait_of_a_stage_is_one_line_the_driver_can_find() {
        let wait = AttestWait {
            stage: "votes-edge",
            named: 53,
            missing_first: vec!["validatorbf".to_owned(), "validatorbw".to_owned()],
            polls: 5,
            elapsed: Duration::from_millis(10_250),
        };
        let line = waited_line(&wait);
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields,
            [
                "waited",
                "votes-edge",
                "53 named",
                "2 without an attestation at first",
                "5 asks again",
                "10250 ms",
                "validatorbf,validatorbw"
            ]
        );
    }

    #[test]
    fn an_offline_run_needs_a_tip_and_no_node() {
        let offline =
            Cli::try_parse_from(["t", "--offline", "--tip", "4", "traffic", "--rounds", "2"]);
        assert!(offline.is_ok(), "{offline:?}");
        assert!(Cli::try_parse_from(["t", "--offline", "fund"]).is_err());
        assert!(
            Cli::try_parse_from([
                "t",
                "--offline",
                "--tip",
                "1",
                "--node",
                "127.0.0.11:27669",
                "fund"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["t", "fund"]).is_err());
        let online = Cli::try_parse_from(["t", "--node", "127.0.0.11:27669", "negative"]);
        assert!(online.is_ok(), "{online:?}");
        assert_eq!(online.unwrap().node.len(), 1);
    }

    #[test]
    fn the_node_may_be_repeated_or_listed_and_only_a_ramp_takes_several() {
        let given = |args: &[&str]| {
            let mut all = vec!["t"];
            all.extend_from_slice(args);
            Cli::try_parse_from(all).expect("parses")
        };
        let repeated = given(&[
            "--node",
            "10.0.0.1:27669",
            "--node",
            "10.0.0.2:27669",
            "ramp",
        ]);
        let listed = given(&["--node", "10.0.0.1:27669,10.0.0.2:27669", "ramp"]);
        assert_eq!(repeated.node, listed.node);
        assert_eq!(repeated.node.len(), 2);
        assert!(
            run(&given(&[
                "--node",
                "10.0.0.1:27669",
                "--node",
                "10.0.0.2:27669",
                "fund"
            ]))
            .is_err()
        );
    }
}
