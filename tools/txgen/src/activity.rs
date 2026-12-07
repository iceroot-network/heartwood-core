//! `activity`: one cycle of a gentle, long-running activity generator for a public development
//! network. Each call reads the state of the chain and of the generator's own state file, makes a
//! small batch of real, signed transactions as the three genesis accounts of the public fixture
//! (never other keys), posts it, prints one `tx` line per transaction with the node's answer, and
//! writes the state file again. A loop outside (tools/devnet-activity) calls it about once a
//! minute, and holds the caps, the stop file and the back-off.
//!
//! What a cycle may send (each only when the chain's rules are in force and the state allows it):
//! a transfer of ROOT every cycle; a transfer to several recipients now and then; a vote of each
//! genesis account (the first three at once, then one now and then) for fixture validators; one or
//! two creations of an asset and the gift of units to the other accounts; transfers of the asset;
//! time-locked transfers of ROOT and their claims when due; hash locks of ROOT, claimed with the
//! secret or refunded after their expiry (only where `seedbed.htlc` is in force, which needs
//! enforced finality); swaps of the asset for ROOT, the maker's offer taken by another account.
//!
//! The state file holds what the generator made and still has to act on (asset ids, open locks) so
//! that a restart goes on. Locks and assets are written down before the post and taken out again
//! when the node refuses their transaction; a lock the chain never shows is dropped after a while.
//!
//! DEVNET ONLY, like the rest of the crate: the accounts are the fixture's.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use heartwood_crypto::assets::{Decimals, EscrowId, SwapOffer, hash_lock, native_asset_id};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};
use serde_json::{Value, json};

use crate::api::{Api, Http, SUBMIT_LIMIT, network_identifier, submit, unattested};
use crate::devnet::Devnet;
use crate::make::{Maker, built};
use crate::mixcli::SlotClock;
use crate::plan::{ONE_ROOT, Plan, Planned, alone, root, vote_entries};
use crate::rng::Rng;
use crate::{Error, Result, fail};

/// How long each step of a call to the node may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// The genesis accounts that act: team-placeholder-1, genesis-1, genesis-2.
const ACTORS: usize = 3;

/// The decimals and supply of an asset the generator makes (two decimals, as the soak's).
const DECIMALS: u8 = 2;
const SUPPLY: u128 = 1_000_000_000_000;

/// What the creator gives each of the other two accounts, in base units.
const GIVE: u128 = 10_000_000_000;

/// What a swap's maker gives (base units of the asset) and wants (whole ROOT).
const SWAP_GIVE: u128 = 200;
const SWAP_WANT_ROOT: u64 = 2;

/// The balance (whole ROOT) a voting account is brought down to, and the balance above which it is: an
/// account above 5% of the supply carries no vote weight (`votes.md` section 3), and each genesis
/// account holds a third of the supply.
const KEEP_ROOT: u128 = 3_000_000;
const REBALANCE_ABOVE: u128 = 3_500_000;

/// The base units of ROOT a hash lock holds.
const HTLC_AMOUNT: u128 = 500;

/// Slots past a round (its length is the number of validators) at which a time lock unlocks.
const TL_AHEAD: u32 = 4;

/// Cycles a lock or an asset the chain never shows is waited for before it is forgotten.
const FORGET_AFTER: u64 = 60;

/// Claims or refunds the node refused this many times drop the lock from the state.
const MAX_FAILS: u64 = 3;

/// Cycles after which a lock that its recipient's open list does not show is taken to be closed.
const GONE_AFTER: u64 = 15;

/// Blocks past the least expiry that a hash lock to be claimed lasts.
const HTLC_EXTRA: u32 = 60;

const ROOT_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The arguments of `activity`.
#[derive(Debug, Args)]
pub struct ActivityArgs {
    /// The state file: what the generator made and still has to act on. Made when missing.
    #[arg(long)]
    pub state: PathBuf,
    /// The seconds a slot lasts.
    #[arg(long, default_value_t = 8)]
    pub block_time: u64,
    /// The most transactions of one cycle.
    #[arg(long, default_value_t = 6)]
    pub max_per_cycle: usize,
    /// The cycles at which an asset is made (one each), such as `3,240`.
    #[arg(long, default_value = "3,240")]
    pub asset_cycles: String,
    /// Once, spread what the second and third genesis account hold above 3,500,000 ROOT over the 53
    /// validators' accounts (one multi-transfer each), so that they are under the supply threshold of
    /// the vote weight rule and their votes carry weight. `--rebalance false` leaves the balances alone
    /// (the votes then carry no weight, and none is sent).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub rebalance: bool,
}

/// A lock the generator opened and has to claim or refund.
#[derive(Debug, Clone)]
struct Lock {
    id: String,
    /// `time` or `htlc`.
    kind: String,
    /// `claim` or `refund`: how an hash lock ends.
    mode: String,
    sender: usize,
    claimant: usize,
    born: u64,
    /// The unlock slot of a time lock, the expiry height of a hash lock.
    unlock: u32,
    secret: Option<String>,
    fails: u64,
}

/// An asset the generator made.
#[derive(Debug, Clone)]
struct Asset {
    id: String,
    issuer: usize,
    born: u64,
    given: bool,
}

#[derive(Debug, Clone, Default)]
struct State {
    cycle: u64,
    created: u64,
    secrets: u64,
    swaps: u64,
    voted: [u64; ACTORS],
    /// The accounts whose excess ROOT has been spread (the cycle, 0 for not yet).
    rebalanced: [u64; ACTORS],
    /// The account that made the last swap's offer, and the tip below which it sends nothing: its
    /// nonce must not move before the swap is in a block (the offer names that nonce).
    hold: usize,
    hold_until: u32,
    assets: Vec<Asset>,
    locks: Vec<Lock>,
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_owned()
}

fn count(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

impl State {
    fn load(path: &Path) -> Result<State> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(Error(format!("reading {}: {e}", path.display()))),
        };
        let v: Value = serde_json::from_str(&raw).map_err(fail("the state file"))?;
        let mut state = State {
            cycle: count(&v, "cycle"),
            created: count(&v, "created"),
            secrets: count(&v, "secrets"),
            swaps: count(&v, "swaps"),
            ..State::default()
        };
        if let Some(list) = v.get("voted").and_then(Value::as_array) {
            for (i, x) in list.iter().take(ACTORS).enumerate() {
                state.voted[i] = x.as_u64().unwrap_or(0);
            }
        }
        state.hold = usize::try_from(count(&v, "hold")).unwrap_or(0);
        state.hold_until = u32::try_from(count(&v, "hold_until")).unwrap_or(0);
        if let Some(list) = v.get("rebalanced").and_then(Value::as_array) {
            for (i, x) in list.iter().take(ACTORS).enumerate() {
                state.rebalanced[i] = x.as_u64().unwrap_or(0);
            }
        }
        for a in v
            .get("assets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            state.assets.push(Asset {
                id: text(a, "id"),
                issuer: usize::try_from(count(a, "issuer")).unwrap_or(0),
                born: count(a, "born"),
                given: a.get("given").and_then(Value::as_bool).unwrap_or(false),
            });
        }
        for l in v
            .get("locks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            state.locks.push(Lock {
                id: text(l, "id"),
                kind: text(l, "kind"),
                mode: text(l, "mode"),
                sender: usize::try_from(count(l, "sender")).unwrap_or(0),
                claimant: usize::try_from(count(l, "claimant")).unwrap_or(0),
                born: count(l, "born"),
                unlock: u32::try_from(count(l, "unlock")).unwrap_or(0),
                secret: l.get("secret").and_then(Value::as_str).map(str::to_owned),
                fails: count(l, "fails"),
            });
        }
        Ok(state)
    }

    fn save(&self, path: &Path) -> Result<()> {
        let v = json!({
            "version": 1,
            "cycle": self.cycle,
            "created": self.created,
            "secrets": self.secrets,
            "swaps": self.swaps,
            "voted": self.voted,
            "rebalanced": self.rebalanced,
            "hold": self.hold,
            "hold_until": self.hold_until,
            "assets": self.assets.iter().map(|a| json!({
                "id": a.id, "issuer": a.issuer, "born": a.born, "given": a.given,
            })).collect::<Vec<_>>(),
            "locks": self.locks.iter().map(|l| json!({
                "id": l.id, "kind": l.kind, "mode": l.mode, "sender": l.sender,
                "claimant": l.claimant, "born": l.born, "unlock": l.unlock,
                "secret": l.secret, "fails": l.fails,
            })).collect::<Vec<_>>(),
        });
        let body = serde_json::to_string_pretty(&v).map_err(fail("the state"))?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body).map_err(fail(&format!("writing {}", tmp.display())))?;
        std::fs::rename(&tmp, path).map_err(fail(&format!("replacing {}", path.display())))
    }
}

/// What the node shows of one account.
#[derive(Debug, Clone, Default)]
struct View {
    nonce: u64,
    mempool_nonce: u64,
    root: u128,
    assets: Vec<(String, u128)>,
    vote: Vec<(String, u16)>,
    claimable: Vec<String>,
    /// Every open lock the account is the recipient of (the first 100).
    recipient: Vec<String>,
    tip: u32,
}

impl View {
    fn holds(&self, asset: &str) -> u128 {
        self.assets
            .iter()
            .find(|(id, _)| id == asset)
            .map_or(0, |(_, n)| *n)
    }
}

fn read_view(api: &dyn Api, network: &str, address: &str) -> Result<View> {
    let request = json!({ "network_identifier": network_identifier(network),
                          "account_identifier": { "address": address } });
    let reply = api.post("/account/details", &request.to_string())?;
    if reply.status != 200 {
        return Err(Error(format!("/account/details answered {}", reply.status)));
    }
    let v: Value = serde_json::from_str(&reply.body).map_err(fail("/account/details"))?;
    let mut view = View {
        nonce: crate::api::number(v.get("nonce"), "the nonce")?,
        mempool_nonce: crate::api::number(v.get("mempool_nonce"), "the pool nonce")?,
        tip: u32::try_from(crate::api::number(
            v.pointer("/block_identifier/index"),
            "the block index",
        )?)
        .map_err(fail("the block index"))?,
        ..View::default()
    };
    for b in v
        .get("balances")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let value: u128 = b
            .get("value")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let id = b
            .pointer("/currency/metadata/asset_id")
            .and_then(Value::as_str)
            .unwrap_or(ROOT_ID)
            .to_owned();
        if id == ROOT_ID {
            view.root = value;
        } else {
            view.assets.push((id, value));
        }
    }
    for e in v
        .get("vote")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(e, "validator");
        let bp = u16::try_from(count(e, "basis_points")).unwrap_or(0);
        view.vote.push((name, bp));
    }
    let rec = v.pointer("/locks/as_recipient").and_then(Value::as_array);
    for l in rec.into_iter().flatten() {
        view.recipient.push(text(l, "lock_id"));
        if l.get("claimable_now").and_then(Value::as_bool) == Some(true) {
            view.claimable.push(text(l, "lock_id"));
        }
    }
    Ok(view)
}

/// What the node says of a lock: `None` when it does not know it (yet).
struct LockInfo {
    state: String,
    expiry_final: bool,
}

fn read_lock(api: &dyn Api, network: &str, id: &str) -> Result<Option<LockInfo>> {
    let request = json!({ "network_identifier": network_identifier(network), "lock_id": id });
    let reply = api.post("/lock", &request.to_string())?;
    if reply.status == 404 {
        return Ok(None);
    }
    if reply.status != 200 {
        return Err(Error(format!(
            "/lock answered {}: {}",
            reply.status, reply.body
        )));
    }
    let v: Value = serde_json::from_str(&reply.body).map_err(fail("/lock"))?;
    let l = v
        .get("lock")
        .ok_or_else(|| Error("/lock has no lock".to_owned()))?;
    Ok(Some(LockInfo {
        state: text(l, "state"),
        expiry_final: l
            .get("expiry_final")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }))
}

/// What a planned transaction does to the state once the node has taken it.
enum Effect {
    None,
    Voted(usize),
    Rebalanced(usize),
    /// A swap: its maker sends nothing for a few blocks.
    Hold(usize),
    Given(String),
    /// A lock or an asset written down before the post: take it out if the node refuses.
    Tentative(String),
    /// A claim or refund: out of the state when taken, one more failure when refused.
    Closes(String),
}

struct Item {
    kind: &'static str,
    detail: String,
    planned: Planned,
    effect: Effect,
}

fn recipients(dev: &Devnet, not: usize) -> Vec<Address> {
    let mut out: Vec<Address> = dev
        .accounts
        .iter()
        .take(ACTORS)
        .enumerate()
        .filter(|(i, _)| *i != not)
        .map(|(_, w)| w.address)
        .collect();
    out.extend(dev.validator_accounts.iter().take(10).map(|w| w.address));
    out
}

fn short(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

/// Run one cycle.
pub fn run(
    dir: &Path,
    node: Option<SocketAddr>,
    seed: &str,
    args: &ActivityArgs,
) -> Result<ExitCode> {
    let node = node.ok_or_else(|| Error("activity posts to a node: give --node".to_owned()))?;
    let http = Http {
        node,
        timeout: CALL_TIMEOUT,
    };
    let dev = Devnet::load(dir)?;
    dev.require_devnet()?;
    if dev.accounts.len() < ACTORS {
        return Err(Error(
            "the devnet has fewer than three genesis accounts".to_owned(),
        ));
    }
    let clock = SlotClock::read(dir, args.block_time)?;
    let mut state = State::load(&args.state)?;
    state.cycle += 1;
    let cycle = state.cycle;
    let hrp = dev.hrp();
    let net = dev.name.clone();
    let asset_cycles: Vec<u64> = args
        .asset_cycles
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();

    let actors: Vec<&crate::keys::Wallet> = dev.accounts.iter().take(ACTORS).collect();
    let mut views = Vec::new();
    for w in &actors {
        views.push(read_view(&http, &net, &w.address.to_text(hrp))?);
    }
    let tip = views[0].tip;
    let height = tip.saturating_add(1);
    let slot = clock.slot_now();
    let params = dev.params_in_force(height, None);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    for (w, v) in actors.iter().zip(&views) {
        plan.nonces.0.push((w.address, v.mempool_nonce));
    }
    let mut rng = Rng::new(seed, &format!("activity-{cycle}"));
    let mut items: Vec<Item> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let cap = args.max_per_cycle.clamp(1, SUBMIT_LIMIT);
    let chain = &dev.scope.chain;
    let time_locks = params.time_lock_params();
    let htlc = params.htlc_params();
    let assets_on = params.seedbed_features().assets;
    let decimals = Decimals::new(18).map_err(|_| Error("the decimals of ROOT".to_owned()))?;
    let round_slots = u32::try_from(dev.validators.len()).unwrap_or(53);

    // Forget what the chain never showed.
    state.locks.retain(|l| l.born + FORGET_AFTER > cycle);
    // An asset whose creation never came to be: the creator's balance does not show it.
    state
        .assets
        .retain(|a| a.given || a.born + FORGET_AFTER > cycle || views[a.issuer].holds(&a.id) > 0);

    // The maker of this cycle's swap (kept out of every other transaction).
    let mut swap_maker: Option<(usize, String)> = None;
    if assets_on && cycle % 13 == 8 {
        'find: for a in state.assets.iter().filter(|a| a.given) {
            for (m, v) in views.iter().enumerate() {
                if v.nonce >= 1 && v.mempool_nonce == v.nonce && v.holds(&a.id) >= SWAP_GIVE {
                    swap_maker = Some((m, a.id.clone()));
                    break 'find;
                }
            }
        }
    }
    let busy = match &swap_maker {
        Some((m, _)) => Some(*m),
        None if tip < state.hold_until => Some(state.hold),
        None => None,
    };
    let pick = |rng: &mut Rng, not: Option<usize>| -> usize {
        loop {
            let i = usize::try_from(rng.below(ACTORS as u64)).unwrap_or(0);
            if Some(i) != busy && Some(i) != not {
                return i;
            }
        }
    };

    // 0. Once: bring the second and third genesis accounts under the vote-weight threshold.
    if args.rebalance {
        for from in 1..ACTORS {
            let held = views[from].root / ONE_ROOT;
            if state.rebalanced[from] == 0 && held > REBALANCE_ABOVE && Some(from) != busy {
                let targets: Vec<Address> =
                    dev.validator_accounts.iter().map(|w| w.address).collect();
                if targets.is_empty() {
                    break;
                }
                let each = Amount::new(
                    (held - KEEP_ROOT) * ONE_ROOT / u128::try_from(targets.len()).unwrap_or(1),
                );
                let outputs: Vec<(Address, Amount)> = targets.iter().map(|a| (*a, each)).collect();
                let w = actors[from];
                let planned =
                    plan.transfer(w, &alone(w), &outputs, Some("devnet activity: spread"))?;
                items.push(Item {
                    kind: "rebalance",
                    detail: format!(
                        "{} spreads its excess over {} validator accounts",
                        w.label,
                        outputs.len()
                    ),
                    planned,
                    effect: Effect::Rebalanced(from),
                });
            }
        }
    }

    // 1. A transfer of ROOT, every cycle.
    {
        let from = pick(&mut rng, None);
        let to = recipients(&dev, from);
        let to = to[usize::try_from(rng.below(to.len() as u64)).unwrap_or(0)];
        let whole = rng.between(1, 5);
        let w = actors[from];
        let planned = plan.transfer(w, &alone(w), &[(to, root(whole))], None)?;
        items.push(Item {
            kind: "transfer",
            detail: format!("{whole} ROOT from {}", w.label),
            planned,
            effect: Effect::None,
        });
    }

    // 2. A transfer to several recipients now and then.
    if cycle % 5 == 0 && items.len() < cap {
        let from = pick(&mut rng, None);
        let pool = recipients(&dev, from);
        let n = usize::try_from(rng.between(3, 6))
            .unwrap_or(3)
            .min(pool.len());
        let mut outputs: Vec<(Address, Amount)> = Vec::new();
        let at = usize::try_from(rng.below(pool.len() as u64)).unwrap_or(0);
        for k in 0..n {
            outputs.push((pool[(at + k) % pool.len()], root(rng.between(1, 3))));
        }
        let w = actors[from];
        let planned = plan.transfer(w, &alone(w), &outputs, Some("devnet activity"))?;
        items.push(Item {
            kind: "multi-transfer",
            detail: format!("{} outputs from {}", outputs.len(), w.label),
            planned,
            effect: Effect::None,
        });
    }

    // 3. Votes: each account once at first, then one now and then.
    if let (Some(limits), true) = (params.vote, items.len() < cap) {
        // Only an account under the supply threshold carries weight (`votes.md` section 3).
        let threshold = dev.genesis_supply / 20;
        let voters: Vec<usize> = (0..ACTORS)
            .filter(|i| Some(*i) != busy && views[*i].root <= threshold)
            .collect();
        if voters.is_empty() {
            notes
                .push("no vote: every acting account is over the vote-weight threshold".to_owned());
        }
        let first = voters.iter().copied().find(|i| state.voted[*i] == 0);
        let again = (cycle % 12 == 0 && !voters.is_empty())
            .then(|| voters[usize::try_from(cycle / 12 % voters.len() as u64).unwrap_or(0)]);
        if let Some(voter) = first.or(again) {
            let names: Vec<String> = dev.validators.iter().take(30).cloned().collect();
            let want = usize::from(limits.min_entries);
            if names.len() >= want {
                match unattested(&http, &net, &names) {
                    Ok(off) if off.is_empty() => {
                        let mut chosen = None;
                        for draw in 0..8 {
                            let mut r =
                                Rng::new(seed, &format!("activity-vote-{voter}-{cycle}-{draw}"));
                            let entries = vote_entries(
                                &mut r,
                                &names,
                                want,
                                limits.max_basis_points_per_validator,
                            );
                            let sum: u32 = entries.iter().map(|(_, bp)| u32::from(*bp)).sum();
                            if entries.len() == want
                                && sum == 10_000
                                && entries != views[voter].vote
                            {
                                chosen = Some(entries);
                                break;
                            }
                        }
                        if let Some(entries) = chosen {
                            let refs: Vec<(&str, u16)> =
                                entries.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
                            let w = actors[voter];
                            let planned =
                                plan.item(w, &alone(w), &|b| built(b.builder.vote(&refs)))?;
                            items.push(Item {
                                kind: "vote",
                                detail: format!("{} for {} validators", w.label, entries.len()),
                                planned,
                                effect: Effect::Voted(voter),
                            });
                        }
                    }
                    Ok(off) => notes.push(format!(
                        "vote skipped: {} validators not attested yet",
                        off.len()
                    )),
                    Err(e) => notes.push(format!("vote skipped: {e}")),
                }
            }
        }
    }

    // 4. An asset: made at the configured cycles, then given to the other two accounts.
    if assets_on && items.len() < cap {
        let due = usize::try_from(state.created).unwrap_or(usize::MAX);
        if asset_cycles.get(due).is_some_and(|c| cycle >= *c) {
            let issuer = 1 + usize::try_from(state.created % 2).unwrap_or(0);
            if Some(issuer) != busy {
                let w = actors[issuer];
                let n = state.created + 1;
                let name = format!("Activity Token {n}");
                let symbol = format!(
                    "ACT{}",
                    char::from(b'A' + u8::try_from(state.created % 26).unwrap_or(0))
                );
                let planned = plan.item(w, &alone(w), &|b| {
                    built(
                        b.builder
                            .asset_create(&name, &symbol, DECIMALS, SUPPLY, None, &[]),
                    )
                })?;
                let id = native_asset_id(
                    chain.chain_id,
                    &chain.genesis_hash,
                    &w.address,
                    planned.nonce,
                );
                let id = hex::encode(id.as_bytes());
                state.assets.push(Asset {
                    id: id.clone(),
                    issuer,
                    born: cycle,
                    given: false,
                });
                state.created += 1;
                items.push(Item {
                    kind: "asset-create",
                    detail: format!("{name} ({symbol}) asset {} by {}", short(&id), w.label),
                    planned,
                    effect: Effect::Tentative(id),
                });
            }
        }
    }
    if assets_on && items.len() < cap {
        let todo = state
            .assets
            .iter()
            .find(|a| {
                !a.given && views[a.issuer].holds(&a.id) >= GIVE * 2 && Some(a.issuer) != busy
            })
            .cloned();
        if let Some(a) = todo {
            let w = actors[a.issuer];
            let outputs: Vec<(Address, Amount)> = actors
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != a.issuer)
                .map(|(_, x)| (x.address, Amount::new(GIVE)))
                .collect();
            let asset = asset_id(&a.id)?;
            let planned = plan.item(w, &alone(w), &|b| {
                built(b.builder.transfer_asset(asset, &outputs))
            })?;
            items.push(Item {
                kind: "asset-give",
                detail: format!("asset {} to the other two accounts", short(&a.id)),
                planned,
                effect: Effect::Given(a.id.clone()),
            });
        }
    }

    // 5. A transfer of an asset.
    if assets_on && cycle % 3 == 0 && items.len() < cap {
        let given: Vec<&Asset> = state.assets.iter().filter(|a| a.given).collect();
        if !given.is_empty() {
            let a = given[usize::try_from(rng.below(given.len() as u64)).unwrap_or(0)];
            let holders: Vec<usize> = (0..ACTORS)
                .filter(|i| Some(*i) != busy && views[*i].holds(&a.id) >= 1_000)
                .collect();
            if !holders.is_empty() {
                let from = holders[usize::try_from(rng.below(holders.len() as u64)).unwrap_or(0)];
                let to = actors[(from + 1 + usize::try_from(rng.below(2)).unwrap_or(0)) % ACTORS];
                let units = rng.between(1, 50);
                let w = actors[from];
                let asset = asset_id(&a.id)?;
                let planned = plan.item(w, &alone(w), &|b| {
                    built(
                        b.builder
                            .transfer_asset(asset, &[(to.address, Amount::new(u128::from(units)))]),
                    )
                })?;
                items.push(Item {
                    kind: "asset-transfer",
                    detail: format!("{units} units of {} from {}", short(&a.id), w.label),
                    planned,
                    effect: Effect::None,
                });
            }
        }
    }

    // 6. A time-locked transfer of ROOT, and the claims that are due.
    if let Some(tl) = time_locks
        && items.len() < cap
        && cycle % 7 == 3
        && state.locks.iter().filter(|l| l.kind == "time").count() < 6
    {
        {
            let from = pick(&mut rng, None);
            let to = (from + 1 + usize::try_from(rng.below(2)).unwrap_or(0)) % ACTORS;
            let entry = tl.min_entry_base_units(decimals).saturating_mul(2);
            let unlock = slot.saturating_add(round_slots).saturating_add(TL_AHEAD);
            let w = actors[from];
            let target = actors[to].address;
            let planned = plan.item(w, &alone(w), &|b| {
                built(
                    b.builder
                        .time_lock_transfer(AssetId::ROOT, &[(target, entry, unlock)]),
                )
            })?;
            let id = EscrowId::time_lock(&planned.tx.id(), 0).to_hex();
            state.locks.push(Lock {
                id: id.clone(),
                kind: "time".to_owned(),
                mode: "claim".to_owned(),
                sender: from,
                claimant: to,
                born: cycle,
                unlock,
                secret: None,
                fails: 0,
            });
            items.push(Item {
                kind: "time-lock",
                detail: format!(
                    "lock {} to {} unlocks at slot {unlock}",
                    short(&id),
                    actors[to].label
                ),
                planned,
                effect: Effect::Tentative(id),
            });
        }
    }
    let mut claimed = 0;
    let open: Vec<Lock> = state.locks.clone();
    for l in open.iter().filter(|l| l.kind == "time") {
        if items.len() >= cap + 2 || claimed >= 2 || Some(l.claimant) == busy {
            continue;
        }
        let v = &views[l.claimant];
        if v.claimable.contains(&l.id) {
            let w = actors[l.claimant];
            let id = lock_id(&l.id)?;
            let planned = plan.item(w, &alone(w), &|b| {
                built(b.builder.time_lock_claim(AssetId::ROOT, &[id]))
            })?;
            claimed += 1;
            items.push(Item {
                kind: "time-lock-claim",
                detail: format!("lock {} by {}", short(&l.id), w.label),
                planned,
                effect: Effect::Closes(l.id.clone()),
            });
        } else if !v.recipient.contains(&l.id) && cycle > l.born + GONE_AFTER {
            // Not open any more (or never opened): nothing to claim.
            state.locks.retain(|x| x.id != l.id);
        }
    }

    // 7. A hash lock of ROOT (where the release has it), its claims and refunds.
    if let Some(hp) = htlc
        && items.len() < cap
        && cycle % 11 == 5
        && state.locks.iter().filter(|l| l.kind == "htlc").count() < 6
    {
        {
            let from = pick(&mut rng, None);
            let to = (from + 1 + usize::try_from(rng.below(2)).unwrap_or(0)) % ACTORS;
            state.secrets += 1;
            let mut r = Rng::new(seed, &format!("activity-secret-{}", state.secrets));
            let mut secret = [0_u8; 32];
            for chunk in secret.chunks_mut(8) {
                chunk.copy_from_slice(&r.next_u64().to_be_bytes());
            }
            let refund = state.secrets % 3 == 0;
            let expiry = height
                .saturating_add(hp.min_lock_blocks)
                .saturating_add(if refund { 0 } else { HTLC_EXTRA });
            let lock = hash_lock(&secret);
            let w = actors[from];
            let target = actors[to].address;
            let planned = plan.item(w, &alone(w), &|b| {
                built(
                    b.builder
                        .htlc_lock(AssetId::ROOT, target, HTLC_AMOUNT, lock, expiry),
                )
            })?;
            let id = EscrowId::htlc(&planned.tx.id()).to_hex();
            state.locks.push(Lock {
                id: id.clone(),
                kind: "htlc".to_owned(),
                mode: if refund { "refund" } else { "claim" }.to_owned(),
                sender: from,
                claimant: to,
                born: cycle,
                unlock: expiry,
                secret: Some(hex::encode(&secret)),
                fails: 0,
            });
            items.push(Item {
                kind: "htlc-lock",
                detail: format!(
                    "lock {} to {} expiry {expiry} ({})",
                    short(&id),
                    actors[to].label,
                    if refund { "to refund" } else { "to claim" }
                ),
                planned,
                effect: Effect::Tentative(id),
            });
        }
    }
    let mut ended = 0;
    let mut read_refunds = 0;
    let open: Vec<Lock> = state.locks.clone();
    for l in open.iter().filter(|l| l.kind == "htlc") {
        let actor = if l.mode == "claim" {
            l.claimant
        } else {
            l.sender
        };
        if items.len() >= cap + 2 || ended >= 2 || Some(actor) == busy {
            continue;
        }
        let w = actors[actor];
        let id = lock_id(&l.id)?;
        if l.mode == "claim" {
            if views[l.claimant].recipient.contains(&l.id) {
                let mut secret = [0_u8; 32];
                let bytes = hex::decode_array::<32>(l.secret.as_deref().unwrap_or(""))
                    .map_err(fail("a stored secret"))?;
                secret.copy_from_slice(&bytes);
                let planned = plan.item(w, &alone(w), &|b| {
                    built(b.builder.htlc_claim(AssetId::ROOT, id, secret))
                })?;
                ended += 1;
                items.push(Item {
                    kind: "htlc-claim",
                    detail: format!("lock {} by {}", short(&l.id), w.label),
                    planned,
                    effect: Effect::Closes(l.id.clone()),
                });
            } else if cycle > l.born + GONE_AFTER {
                state.locks.retain(|x| x.id != l.id);
            }
        } else if tip >= l.unlock && read_refunds < 1 {
            // A refund waits for the expiry to be final: ask the node about one lock a cycle.
            read_refunds += 1;
            match read_lock(&http, &net, &l.id) {
                Ok(Some(info)) if info.state == "open" => {
                    if info.expiry_final {
                        let planned = plan.item(w, &alone(w), &|b| {
                            built(b.builder.htlc_refund(AssetId::ROOT, id))
                        })?;
                        ended += 1;
                        items.push(Item {
                            kind: "htlc-refund",
                            detail: format!("lock {} by {}", short(&l.id), w.label),
                            planned,
                            effect: Effect::Closes(l.id.clone()),
                        });
                    }
                }
                Ok(Some(_)) => state.locks.retain(|x| x.id != l.id),
                Ok(None) if cycle > l.born + GONE_AFTER => state.locks.retain(|x| x.id != l.id),
                Ok(None) => {}
                Err(e) => notes.push(format!("lock read failed: {e}")),
            }
        }
    }

    // 8. A swap: the maker's offer of the asset for ROOT, taken by another account.
    if let Some((m, asset_hex)) = swap_maker.clone() {
        let taker = (0..ACTORS).find(|t| *t != m && views[*t].root > 10 * ONE_ROOT);
        if let (Some(t), true) = (taker, items.len() < cap + 2) {
            let asset = asset_id(&asset_hex)?;
            let from_maker = actors[m];
            let tk = actors[t];
            let offer = SwapOffer::new(
                from_maker.address,
                asset,
                SWAP_GIVE,
                AssetId::ROOT,
                u128::from(SWAP_WANT_ROOT) * ONE_ROOT,
                height.saturating_add(10_000),
                views[m].nonce,
            )
            .map_err(|e| Error(format!("the offer: {e}")))?;
            let planned = plan.item(tk, &alone(tk), &|body| {
                let witness = body.offer_witness(&offer, &alone(from_maker), false, None)?;
                built(body.builder.swap(offer, witness))
            })?;
            state.swaps += 1;
            items.push(Item {
                kind: "swap",
                detail: format!(
                    "{} gives {SWAP_GIVE} units of {} for {SWAP_WANT_ROOT} ROOT, taken by {}",
                    from_maker.label,
                    short(&asset_hex),
                    tk.label
                ),
                planned,
                effect: Effect::Hold(m),
            });
        }
    }

    for note in &notes {
        println!("note\t{note}");
    }
    // Write down what the post may create, then post.
    state.save(&args.state)?;
    let mut posted = 0_usize;
    let mut accepted = 0_usize;
    let mut refused = 0_usize;
    for chunk in items.chunks_mut(SUBMIT_LIMIT) {
        let bytes: Vec<Vec<u8>> = chunk
            .iter()
            .map(|i| i.planned.tx.bytes().to_vec())
            .collect();
        let sent = submit(&http, &net, &bytes)?;
        for (pos, item) in chunk.iter().enumerate() {
            posted += 1;
            let id = item.planned.tx.id().to_hex();
            let (word, reason) = if sent.accepted.contains(&id) {
                accepted += 1;
                ("accepted", String::new())
            } else if let Some((_, code)) = sent.invalid.iter().find(|(p, _)| *p == pos) {
                refused += 1;
                ("refused", code.clone())
            } else {
                refused += 1;
                ("not-admitted", "excess".to_owned())
            };
            println!(
                "tx\t{}\t{}\t{}\t{}\t{}\t{}",
                item.kind,
                item.planned.sender.to_text(hrp),
                id,
                word,
                reason,
                item.detail
            );
            let ok = word == "accepted";
            match &item.effect {
                Effect::None => {}
                Effect::Voted(v) if ok => state.voted[*v] = cycle,
                Effect::Voted(_) => {}
                Effect::Rebalanced(a) if ok => state.rebalanced[*a] = cycle,
                Effect::Rebalanced(_) => {}
                Effect::Hold(m) if ok => {
                    state.hold = *m;
                    state.hold_until = tip.saturating_add(3);
                }
                Effect::Hold(_) => {}
                Effect::Given(a) if ok => {
                    if let Some(x) = state.assets.iter_mut().find(|x| &x.id == a) {
                        x.given = true;
                    }
                }
                Effect::Given(_) => {}
                Effect::Tentative(id) if !ok => {
                    state.locks.retain(|l| &l.id != id);
                    state.assets.retain(|a| &a.id != id);
                    if item.kind == "asset-create" {
                        state.created = state.created.saturating_sub(1);
                    }
                }
                Effect::Tentative(_) => {}
                Effect::Closes(id) if ok => state.locks.retain(|l| &l.id != id),
                Effect::Closes(id) => {
                    if let Some(l) = state.locks.iter_mut().find(|l| &l.id == id) {
                        l.fails += 1;
                    }
                    state.locks.retain(|l| l.fails < MAX_FAILS);
                }
            }
        }
    }
    state.save(&args.state)?;
    println!(
        "cycle\t{cycle}\ttip {tip}\tslot {slot}\tposted {posted}\taccepted {accepted}\trefused {refused}\topen locks {}\tassets {}",
        state.locks.len(),
        state.assets.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn asset_id(text: &str) -> Result<AssetId> {
    hex::decode_array::<32>(text)
        .map(AssetId::from_bytes)
        .map_err(|_| Error(format!("{text:?} is not an asset id")))
}

fn lock_id(text: &str) -> Result<EscrowId> {
    hex::decode_array::<32>(text)
        .map(EscrowId::from_bytes)
        .map_err(|_| Error(format!("{text:?} is not a lock id")))
}
