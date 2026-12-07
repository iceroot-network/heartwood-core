//! What the generator sends: `fund`, `traffic` and the negative set, as stages of planned
//! transactions. A plan is made without a node: the test wallets start at nonce 0, so every nonce
//! follows from the plan itself, and every choice (amounts, names, votes) follows from the seed.
//!
//! The cast of a seed is the set of wallets the plan uses: four payers, an account that takes a
//! second key, one that rotates its key, one that becomes a 2-of-3 multisig, a name holder and the
//! fresh account that claims its name, three accounts that register as validators, and a probe for
//! the negative set. `fund` pays each of them from the first genesis account. `traffic` then sends
//! every operation: the first transactions of all accounts (stage `accounts`), the transactions
//! that need those confirmed (stage `follow-ups`), and `rounds` rounds of transfers, burns and
//! votes. A stage is posted whole and confirmed before the next one starts.

use heartwood_crypto::transactions::builders::BuildError;
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction};
use heartwood_crypto::validation::names::{NameRules, check_name};
use heartwood_primitives::{Address, Amount, KeyRole};

use crate::devnet::Devnet;
use crate::keys::Wallet;
use crate::make::{Body, Fee, Maker, built};
use crate::rng::Rng;
use crate::{Error, Result, fail};

/// One ROOT in base units.
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;

/// What each wallet of the cast is paid by `fund`.
pub const FUND_ROOT: u128 = 2_000 * ONE_ROOT;

/// How far above the tip a name claim's authorization stays valid, in blocks.
pub const CLAIM_BLOCKS: u32 = 100_000;

/// A second answer a refused transaction may be given and still be right: once the confirmed
/// nonce of `account` is above `past`, the pool judges the transaction against the changed state
/// and refuses it with `code`. A flood of swaps of one maker is first refused `nonce_reserved`
/// while the first swap is pending, and `offer_nonce_mismatch` once that swap is in a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    /// The account whose nonce moves.
    pub account: Address,
    /// The nonce the account is at before it moves.
    pub past: u64,
    /// The refusal that is right once it has moved.
    pub code: &'static str,
}

/// A transaction of a plan.
#[derive(Clone)]
pub struct Planned {
    /// The sending account.
    pub sender: Address,
    /// The transaction's nonce.
    pub nonce: u64,
    /// The signed transaction.
    pub tx: Transaction<Operation>,
    /// For the negative set: the refusal code the rules answer with.
    pub expect: Option<&'static str>,
    /// For the negative set: the refusal that is also right once an account's nonce has moved.
    pub moved: Option<Moved>,
}

impl Planned {
    /// The operation's name.
    pub fn operation(&self) -> &'static str {
        self.tx.type_name()
    }
}

/// Transactions posted together and confirmed together.
pub struct Stage {
    /// The stage's name.
    pub name: &'static str,
    /// Its transactions, in the order they are posted.
    pub items: Vec<Planned>,
}

impl Stage {
    /// The validators the stage's votes name, each once, in name order: the validators a node's
    /// pool must show online before it takes the votes (`api.md`, `validator_offline`).
    pub fn voted_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for item in &self.items {
            if let Operation::Vote(vote) = &item.tx.unsigned().operation {
                names.extend(vote.entries.iter().map(|entry| entry.name.clone()));
            }
        }
        names.sort();
        names.dedup();
        names
    }
}

/// A validator the traffic registers: the account, its keys and the keys it updates to.
pub struct Candidate {
    /// The account.
    pub account: Wallet,
    /// The consensus key it registers.
    pub consensus: Wallet,
    /// The node key it registers.
    pub node: Wallet,
    /// The consensus key an update gives it.
    pub next_consensus: Wallet,
    /// The node key an update gives it.
    pub next_node: Wallet,
    /// The name it registers.
    pub name: String,
}

/// The wallets and names a seed makes.
pub struct Cast {
    /// The four payers: transfers, burns, votes.
    pub payers: Vec<Wallet>,
    /// The account that takes a second key, and that key.
    pub second: Wallet,
    /// The second key.
    pub second_key: Wallet,
    /// The account that rotates its key, and the new key.
    pub rotate: Wallet,
    /// The new account key.
    pub rotate_key: Wallet,
    /// The account that becomes a multisig, and the three member keys.
    pub multisig: Wallet,
    /// The members of the multisig.
    pub members: Vec<Wallet>,
    /// The account that registers a name.
    pub holder: Wallet,
    /// The fresh account that claims the name.
    pub claimant: Wallet,
    /// The three accounts that register as validators.
    pub candidates: Vec<Candidate>,
    /// The account every transaction of the negative set comes from.
    pub probe: Wallet,
    /// The name the holder registers.
    pub name: String,
    /// An address nobody holds: the payers' fresh recipient.
    pub fresh: Address,
}

/// A name of `length` letters that the name rules of list version 1 accept.
pub(crate) fn name(seed: &str, label: &str, length: usize) -> Result<String> {
    let rules = NameRules::for_version(1).map_err(fail("the name rules"))?;
    let mut rng = Rng::new(seed, label);
    (0..64)
        .map(|_| rng.letters(length))
        .find(|candidate| check_name(candidate, &rules, false).is_ok())
        .ok_or_else(|| Error(format!("no acceptable name for {label}")))
}

impl Cast {
    /// The cast of the seed text `seed`.
    pub fn new(seed: &str) -> Result<Cast> {
        let wallet = |label: &str, index: u32| Wallet::derived(seed, label, index);
        let candidate = |index: u32| -> Result<Candidate> {
            Ok(Candidate {
                account: wallet("validator", index),
                consensus: wallet("consensus", index),
                node: wallet("node", index),
                next_consensus: wallet("next-consensus", index),
                next_node: wallet("next-node", index),
                name: name(seed, &format!("validator-name{index}"), 11)?,
            })
        };
        Ok(Cast {
            payers: (0..4).map(|i| wallet("payer", i)).collect(),
            second: wallet("second", 0),
            second_key: wallet("second-key", 0),
            rotate: wallet("rotate", 0),
            rotate_key: wallet("rotate-key", 0),
            multisig: wallet("multisig", 0),
            members: (0..3).map(|i| wallet("member", i)).collect(),
            holder: wallet("holder", 0),
            claimant: wallet("claimant", 0),
            candidates: (0..3).map(candidate).collect::<Result<_>>()?,
            probe: wallet("probe", 0),
            name: name(seed, "holder-name", 10)?,
            fresh: wallet("fresh", 0).address,
        })
    }

    /// The accounts `fund` pays, in order.
    pub fn funded(&self) -> Vec<&Wallet> {
        let mut funded: Vec<&Wallet> = self.payers.iter().collect();
        funded.extend([&self.second, &self.rotate, &self.multisig]);
        funded.extend([&self.holder, &self.claimant]);
        funded.extend(self.candidates.iter().map(|c| &c.account));
        funded.push(&self.probe);
        funded
    }
}

/// The nonce the next transaction of each account takes.
pub(crate) struct Nonces(pub(crate) Vec<(Address, u64)>);

impl Nonces {
    /// The nonce the next transaction of `address` takes, and count it as taken.
    pub(crate) fn take(&mut self, address: Address) -> u64 {
        match self.0.iter_mut().find(|(known, _)| *known == address) {
            Some((_, last)) => {
                *last += 1;
                *last
            }
            None => {
                self.0.push((address, 1));
                1
            }
        }
    }

    /// Give back the last nonce `address` took: the transaction that took it is never applied (a
    /// swap the pool evicts or replaces), so the account's next transaction takes it again.
    pub(crate) fn release(&mut self, address: Address) {
        if let Some((_, last)) = self.0.iter_mut().find(|(known, _)| *known == address) {
            *last = last.saturating_sub(1);
        }
    }

    /// The nonce the next transaction of `address` takes, counted as not taken: the nonce of a
    /// transaction the rules refuse, which the account's next real transaction takes again.
    pub(crate) fn peek(&self, address: Address) -> u64 {
        self.0
            .iter()
            .find(|(known, _)| *known == address)
            .map_or(1, |(_, last)| last + 1)
    }
}

pub(crate) fn root(whole: u64) -> Amount {
    Amount::new(u128::from(whole) * ONE_ROOT)
}

pub(crate) fn key(member: u8, wallet: &Wallet) -> MemberKey<'_> {
    MemberKey {
        member,
        secret: &wallet.secret,
    }
}

/// The signing keys of one wallet as member 0.
pub(crate) fn alone(wallet: &Wallet) -> [MemberKey<'_>; 1] {
    [key(0, wallet)]
}

/// The pieces a plan is made of.
pub(crate) struct Plan<'a> {
    maker: &'a Maker<'a>,
    pub(crate) nonces: Nonces,
}

impl<'a> Plan<'a> {
    /// A plan whose accounts all start at nonce 0.
    pub(crate) fn new(maker: &'a Maker<'a>) -> Plan<'a> {
        Plan {
            maker,
            nonces: Nonces(Vec::new()),
        }
    }

    /// A transaction of `sender` that the rules refuse with `expect`: well formed, signed by
    /// `signers`, at the nonce the sender's next transaction would take. It takes no nonce, so
    /// the items planned after it do not move.
    pub(crate) fn refused(
        &mut self,
        sender: &Wallet,
        signers: &[MemberKey<'_>],
        expect: &'static str,
        body: &dyn Fn(
            &Body<'_>,
        )
            -> Result<heartwood_crypto::transactions::UnsignedTransaction<Operation>>,
    ) -> Result<Planned> {
        self.refused_fee(sender, signers, Fee::Floor, expect, body)
    }

    /// [`Plan::refused`] paying `fee`: a transaction the rules refuse for what it pays.
    pub(crate) fn refused_fee(
        &mut self,
        sender: &Wallet,
        signers: &[MemberKey<'_>],
        fee: Fee,
        expect: &'static str,
        body: &dyn Fn(
            &Body<'_>,
        )
            -> Result<heartwood_crypto::transactions::UnsignedTransaction<Operation>>,
    ) -> Result<Planned> {
        let nonce = self.nonces.peek(sender.address);
        let tx = self.maker.make(sender.address, nonce, signers, fee, body)?;
        Ok(Planned {
            sender: sender.address,
            nonce,
            tx,
            expect: Some(expect),
            moved: None,
        })
    }

    pub(crate) fn item(
        &mut self,
        sender: &Wallet,
        signers: &[MemberKey<'_>],
        body: &dyn Fn(
            &Body<'_>,
        )
            -> Result<heartwood_crypto::transactions::UnsignedTransaction<Operation>>,
    ) -> Result<Planned> {
        self.item_fee(sender, signers, Fee::Floor, body)
    }

    /// [`Plan::item`] paying `fee`.
    pub(crate) fn item_fee(
        &mut self,
        sender: &Wallet,
        signers: &[MemberKey<'_>],
        fee: Fee,
        body: &dyn Fn(
            &Body<'_>,
        )
            -> Result<heartwood_crypto::transactions::UnsignedTransaction<Operation>>,
    ) -> Result<Planned> {
        let nonce = self.nonces.take(sender.address);
        let tx = self.maker.make(sender.address, nonce, signers, fee, body)?;
        Ok(Planned {
            sender: sender.address,
            nonce,
            tx,
            expect: None,
            moved: None,
        })
    }

    /// A transfer of ROOT from `sender`, signed by `signers`.
    pub(crate) fn transfer(
        &mut self,
        sender: &Wallet,
        signers: &[MemberKey<'_>],
        outputs: &[(Address, Amount)],
        memo: Option<&str>,
    ) -> Result<Planned> {
        self.item(sender, signers, &|b| {
            let builder = match memo {
                Some(text) => built(b.builder.clone().with_memo(text))?,
                None => b.builder.clone(),
            };
            built(builder.transfer(outputs))
        })
    }
}

/// `fund`: the first genesis account pays every wallet of the cast. `source_nonce` is the
/// account's confirmed nonce.
pub fn fund(dev: &Devnet, cast: &Cast, tip: u32, source_nonce: u64) -> Result<Stage> {
    let source = dev
        .accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let outputs: Vec<(Address, Amount)> = cast
        .funded()
        .iter()
        .map(|wallet| (wallet.address, Amount::new(FUND_ROOT)))
        .collect();
    let nonce = source_nonce.saturating_add(1);
    let tx = maker.make(source.address, nonce, &alone(source), Fee::Floor, &|b| {
        built(b.builder.transfer(&outputs))
    })?;
    let item = Planned {
        sender: source.address,
        nonce,
        tx,
        expect: None,
        moved: None,
    };
    Ok(Stage {
        name: "fund",
        items: vec![item],
    })
}

/// A vote of `count` entries over `names`: every entry between 1 and `cap` basis points, the
/// entries summing to 10,000.
pub(crate) fn vote_entries(
    rng: &mut Rng,
    names: &[String],
    count: usize,
    cap: u16,
) -> Vec<(String, u16)> {
    let count = count.max(1);
    let total = 10_000_u32;
    let share = u16::try_from(total / u32::try_from(count).unwrap_or(1)).unwrap_or(1);
    let share = share.clamp(1, cap);
    // Spread the remainder one basis point at a time over the entries that are under the cap.
    let mut points = vec![share; count];
    let mut left = total.saturating_sub(u32::from(share) * u32::try_from(count).unwrap_or(0));
    let mut at = 0;
    while left > 0 && at < count * usize::from(cap) {
        if let Some(entry) = points.get_mut(at % count).filter(|p| **p < cap) {
            *entry += 1;
            left -= 1;
        }
        at += 1;
    }
    // Move points between entries, so that seeds differ, staying in 1..=cap.
    for _ in 0..count * 3 {
        let from = usize::try_from(rng.below(count as u64)).unwrap_or(0);
        let to = usize::try_from(rng.below(count as u64)).unwrap_or(0);
        let step = u16::try_from(rng.between(1, 40)).unwrap_or(1);
        let (a, b) = (points.get(from).copied(), points.get(to).copied());
        if let (Some(a), Some(b)) = (a, b)
            && from != to
            && a > step
            && b.saturating_add(step) <= cap
        {
            points[from] = a.saturating_sub(step);
            points[to] = b.saturating_add(step);
        }
    }
    // The validators voted for: `count` of the names, picked by the seed.
    let mut pool: Vec<&String> = names.iter().collect();
    let mut chosen = Vec::with_capacity(count);
    while chosen.len() < count && !pool.is_empty() {
        let at = usize::try_from(rng.below(pool.len() as u64)).unwrap_or(0);
        chosen.push(pool.swap_remove(at).clone());
    }
    chosen.into_iter().zip(points).collect()
}

/// `traffic`: every operation, with `rounds` rounds of recurring transfers, burns and votes.
pub fn traffic(dev: &Devnet, cast: &Cast, seed: &str, tip: u32, rounds: u32) -> Result<Vec<Stage>> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan {
        maker: &maker,
        nonces: Nonces(Vec::new()),
    };
    let limits = params
        .vote
        .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
    let burn_minimum = params
        .burn_minimum_amount
        .ok_or_else(|| Error("the milestone sets no burn minimum".to_owned()))?;
    let mut rng = Rng::new(seed, "traffic");
    let [p0, p1, p2, p3] = cast.payers.as_slice() else {
        return Err(Error("the cast has four payers".to_owned()));
    };
    let [m0, m1, m2] = cast.members.as_slice() else {
        return Err(Error("the cast has three multisig members".to_owned()));
    };
    let amount = |rng: &mut Rng| root(rng.between(1, 50));
    let vote = |rng: &mut Rng| -> Result<Vec<(String, u16)>> {
        let most = usize::from(limits.max_entries).min(dev.validators.len());
        let least = usize::from(limits.min_entries);
        if most < least {
            return Err(Error(format!(
                "the devnet has {} validators, a vote names at least {least}",
                dev.validators.len()
            )));
        }
        let count = rng.between(least as u64, most as u64);
        Ok(vote_entries(
            rng,
            &dev.validators,
            usize::try_from(count).unwrap_or(least),
            limits.max_basis_points_per_validator,
        ))
    };

    // Stage `accounts`: the first transaction of every account.
    let mut accounts = Vec::new();
    let to = [
        (p1.address, amount(&mut rng)),
        (p2.address, amount(&mut rng)),
    ];
    accounts.push(plan.transfer(p0, &alone(p0), &to, Some("heartwood txgen"))?);
    let burn = Amount::new(
        burn_minimum.saturating_add(u128::from(rng.between(1, 3)).saturating_mul(ONE_ROOT)),
    );
    accounts.push(plan.item(p1, &alone(p1), &|b| built(b.builder.burn(burn)))?);
    let first_vote = vote(&mut rng)?;
    let entries: Vec<(&str, u16)> = first_vote.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
    accounts.push(plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&entries)))?);
    let fresh = [(cast.fresh, amount(&mut rng))];
    accounts.push(plan.transfer(p3, &alone(p3), &fresh, None)?);
    accounts.push(plan.item(&cast.second, &alone(&cast.second), &|b| {
        let proven = b.prove(KeyRole::Second, &cast.second_key.secret)?;
        built(b.builder.second_key_register(proven))
    })?);
    accounts.push(plan.item(&cast.rotate, &alone(&cast.rotate), &|b| {
        let proven = b.prove(KeyRole::Account, &cast.rotate_key.secret)?;
        built(b.builder.key_rotate(RotateTarget::Account, proven))
    })?);
    let publics = [m0.public.clone(), m1.public.clone(), m2.public.clone()];
    accounts.push(plan.item(&cast.multisig, &alone(&cast.multisig), &|b| {
        built(b.builder.multisig_register(2, &publics))
    })?);
    accounts.push(plan.item(&cast.holder, &alone(&cast.holder), &|b| {
        built(b.builder.name_register(&cast.name))
    })?);
    for candidate in &cast.candidates {
        accounts.push(
            plan.item(&candidate.account, &alone(&candidate.account), &|b| {
                let consensus = b.prove(KeyRole::Consensus, &candidate.consensus.secret)?;
                let node = b.prove(KeyRole::Node, &candidate.node.secret)?;
                built(
                    b.builder
                        .validator_register(Some(&candidate.name), consensus, node),
                )
            })?,
        );
    }

    // Stage `follow-ups`: what needs the first stage confirmed.
    let mut follow = Vec::new();
    let back = [(p0.address, amount(&mut rng))];
    let two = [key(0, &cast.second), key(1, &cast.second_key)];
    follow.push(plan.transfer(&cast.second, &two, &back, None)?);
    follow.push(plan.transfer(&cast.rotate, &alone(&cast.rotate_key), &back, None)?);
    let signers = [key(0, m0), key(2, m2)];
    follow.push(plan.transfer(&cast.multisig, &signers, &back, None)?);
    let expiry = tip.saturating_add(CLAIM_BLOCKS);
    follow.push(plan.item(&cast.claimant, &alone(&cast.claimant), &|b| {
        let authorization = b.authorize(
            &cast.name,
            cast.holder.address,
            1,
            expiry,
            &alone(&cast.holder),
        )?;
        built(
            b.builder
                .name_claim(&cast.name, cast.holder.address, 1, expiry, authorization),
        )
    })?);
    let [first, second, third] = cast.candidates.as_slice() else {
        return Err(Error("the cast has three validator candidates".to_owned()));
    };
    let payout = cast.fresh;
    let days = if rng.below(2) == 0 { 1 } else { 7 };
    let share = u16::try_from(rng.between(0, 10_000)).unwrap_or(0);
    follow.push(plan.item(&first.account, &alone(&first.account), &|b| {
        built(b.builder.share_declare(share, days, payout))
    })?);
    follow.push(plan.item(&first.account, &alone(&first.account), &|b| {
        let proven = b.prove(KeyRole::Node, &first.next_node.secret)?;
        built(b.builder.validator_update(KeyRole::Node, proven))
    })?);
    follow.push(plan.item(&first.account, &alone(&first.account), &|b| {
        let proven = b.prove(KeyRole::Consensus, &first.next_consensus.secret)?;
        built(b.builder.validator_update(KeyRole::Consensus, proven))
    })?);
    follow.push(plan.item(&second.account, &alone(&second.account), &|b| {
        built(b.builder.validator_resign(ResignKind::Temporary))
    })?);
    follow.push(plan.item(&third.account, &alone(&third.account), &|b| {
        built(b.builder.validator_resign(ResignKind::Permanent))
    })?);
    let changed = vote(&mut rng)?;
    let again: Vec<(&str, u16)> = changed.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
    if again == entries {
        return Err(Error(
            "the second vote is the first: pick another seed".to_owned(),
        ));
    }
    follow.push(plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&again)))?);
    follow.push(plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&[])))?);

    let mut stages = vec![
        Stage {
            name: "accounts",
            items: accounts,
        },
        Stage {
            name: "follow-ups",
            items: follow,
        },
    ];
    // The recurring rounds: transfers, burns and a vote withdrawal and cast by payer 2.
    for _ in 0..rounds {
        let mut round = Vec::new();
        let to = [(p3.address, amount(&mut rng))];
        round.push(plan.transfer(p0, &alone(p0), &to, None)?);
        let burn = Amount::new(
            burn_minimum.saturating_add(u128::from(rng.between(1, 3)).saturating_mul(ONE_ROOT)),
        );
        round.push(plan.item(p1, &alone(p1), &|b| built(b.builder.burn(burn)))?);
        let more = vote(&mut rng)?;
        let entries: Vec<(&str, u16)> = more.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
        round.push(plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&entries)))?);
        stages.push(Stage {
            name: "round",
            items: round,
        });
    }
    Ok(stages)
}

/// The negative set: transactions that are well formed and signed by their own key, and that
/// the rules refuse. All of them come from the probe at nonce 1, so none changes the state and
/// the set can be sent again. The refusal each expects is the rules' stable code.
pub fn negative(dev: &Devnet, cast: &Cast, tip: u32) -> Result<Stage> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let probe = &cast.probe;
    let burn_minimum = params
        .burn_minimum_amount
        .ok_or_else(|| Error("the milestone sets no burn minimum".to_owned()))?;
    let taken = dev.validators.first().ok_or_else(|| {
        Error("the devnet has no genesis validator, so no name is taken".to_owned())
    })?;
    let to = [(cast.fresh, root(1))];
    let case = |nonce: u64,
                fee: Fee,
                expect: &'static str,
                body: &dyn Fn(
        &Body<'_>,
    ) -> Result<
        heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    >|
     -> Result<Planned> {
        let tx = maker.make(probe.address, nonce, &alone(probe), fee, body)?;
        Ok(Planned {
            sender: probe.address,
            nonce,
            tx,
            expect: Some(expect),
            moved: None,
        })
    };
    let huge = [(cast.fresh, root(1_000_000_000))];
    let items = vec![
        case(1, Fee::Floor, "insufficient_balance", &|b| {
            built(b.builder.transfer(&huge))
        })?,
        case(5, Fee::Floor, "bad_nonce", &|b| {
            built(b.builder.transfer(&to))
        })?,
        case(1, Fee::Floor, "name_taken", &|b| {
            built(b.builder.name_register(taken))
        })?,
        case(1, Fee::Floor, "burn_below_minimum", &|b| {
            built(b.builder.burn(Amount::new(burn_minimum.saturating_sub(1))))
        })?,
        case(1, Fee::UnderFloor, "fee_too_low", &|b| {
            built(b.builder.transfer(&to))
        })?,
    ];
    Ok(Stage {
        name: "negative",
        items,
    })
}

impl From<BuildError> for Error {
    fn from(error: BuildError) -> Error {
        Error(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(count: usize) -> Vec<String> {
        (0..count)
            .map(|i| {
                format!(
                    "validator{}",
                    char::from(b'a' + u8::try_from(i % 26).unwrap_or(0))
                        .to_string()
                        .repeat(1 + i / 26)
                )
            })
            .collect()
    }

    #[test]
    fn a_vote_names_distinct_validators_and_sums_to_ten_thousand_within_the_cap() {
        let all = names(53);
        let mut rng = Rng::new("seed", "votes");
        for count in 20..=53 {
            let entries = vote_entries(&mut rng, &all, count, 500);
            assert_eq!(entries.len(), count);
            let sum: u32 = entries.iter().map(|(_, bp)| u32::from(*bp)).sum();
            assert_eq!(sum, 10_000, "{count}");
            assert!(
                entries.iter().all(|(_, bp)| (1..=500).contains(bp)),
                "{count}"
            );
            let distinct: std::collections::BTreeSet<&String> =
                entries.iter().map(|(n, _)| n).collect();
            assert_eq!(distinct.len(), count);
        }
    }

    #[test]
    fn the_cast_is_made_of_distinct_wallets_that_follow_the_seed() {
        let cast = Cast::new("seed").unwrap();
        let funded = cast.funded();
        assert_eq!(funded.len(), 13);
        let addresses: std::collections::BTreeSet<[u8; 32]> =
            funded.iter().map(|w| *w.address.as_bytes()).collect();
        assert_eq!(addresses.len(), 13);
        // The keys the traffic introduces are keys of no funded account.
        let keys = [&cast.second_key, &cast.rotate_key]
            .into_iter()
            .chain(&cast.members)
            .chain(
                cast.candidates
                    .iter()
                    .flat_map(|c| [&c.consensus, &c.node, &c.next_consensus, &c.next_node]),
            );
        for wallet in keys {
            assert!(
                !addresses.contains(wallet.address.as_bytes()),
                "{}",
                wallet.label
            );
        }
        let again = Cast::new("seed").unwrap();
        assert_eq!(cast.name, again.name);
        assert_ne!(cast.name, Cast::new("another").unwrap().name);
        let rules = NameRules::for_version(1).unwrap();
        for candidate in &cast.candidates {
            assert!(
                check_name(&candidate.name, &rules, false).is_ok(),
                "{}",
                candidate.name
            );
        }
        assert!(check_name(&cast.name, &rules, false).is_ok());
    }

    #[test]
    fn nonces_count_up_from_one_for_each_account() {
        let (a, b) = (Address::from_bytes([1; 32]), Address::from_bytes([2; 32]));
        let mut nonces = Nonces(Vec::new());
        assert_eq!(
            (
                nonces.take(a),
                nonces.take(a),
                nonces.take(b),
                nonces.take(a)
            ),
            (1, 2, 1, 3)
        );
    }
}
