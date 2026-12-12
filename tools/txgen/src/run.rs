//! Posting a plan to a node and waiting for it: each stage is posted in batches of the pool's
//! per-request count and then confirmed, by reading the senders' nonces until each has reached
//! the nonce of its last transaction in the stage.

use std::time::{Duration, Instant};

use heartwood_primitives::Address;

use crate::api::{Api, SUBMIT_LIMIT, Submitted, account_state, submit, unattested};
use crate::devnet::Devnet;
use crate::edge::{Edge, Phase};
use crate::plan::{Cast, Moved, Planned, Stage};
use crate::{Error, Result};

/// How often the nonces are read while a stage is confirmed.
pub const POLL: Duration = Duration::from_secs(2);

/// How often the tip is read while a stage waits for a new block.
pub const NEW_BLOCK_TICK: Duration = Duration::from_millis(500);

/// The ticks in one poll ([`POLL`]).
pub const NEW_BLOCK_TICKS_PER_POLL: u64 = 4;

/// How many answers of a negative set go by between two reads of the nonce a second refusal
/// depends on.
pub const SETTLE_EVERY: usize = 50;

/// What a node is asked, and how long the runner waits.
pub struct Runner<'a> {
    /// The node.
    pub api: &'a dyn Api,
    /// The network's name.
    pub network: &'a str,
    /// The wait between two polls (`std::thread::sleep` in the command).
    pub pause: &'a dyn Fn(Duration),
    /// The polls before a stage is given up.
    pub polls: u32,
    /// Called with each transaction posted, to print it.
    pub report: &'a dyn Fn(&Planned, &str),
    /// Called with what a stage that votes waited for, before the stage is posted.
    pub waited: &'a dyn Fn(&AttestWait),
}

/// What a stage that votes waited for before it was posted: the node's pool refuses a vote for a
/// seated validator that no attestation shows online (`validator_offline`), and a validator is online
/// only after its first attestation, so the stage waits until the node shows every seated validator its
/// votes name, and votes for all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestWait {
    /// The stage.
    pub stage: &'static str,
    /// How many validators the stage's votes name.
    pub named: usize,
    /// The named validators the node showed no attestation for when the stage asked first.
    pub missing_first: Vec<String>,
    /// How many times the node was asked again after the first.
    pub polls: u32,
    /// How long the wait took.
    pub elapsed: Duration,
}

/// The blocks each awaited phase of an edge stage took: `(the phase's name, blocks)`.
pub type Measures = Vec<(&'static str, u64)>;

/// What the node said to one transaction of the negative set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The operation's name.
    pub operation: &'static str,
    /// The refusal the transaction expects.
    pub expected: Option<&'static str>,
    /// The refusal the node gave, `accepted` if it admitted the transaction, or `None` if it
    /// gave neither.
    pub got: Option<String>,
}

impl Verdict {
    /// Whether the node refused as expected.
    pub fn agrees(&self) -> bool {
        self.expected.is_some() && self.got.as_deref() == self.expected
    }
}

/// What a stage did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StageReport {
    /// The transactions the node admitted.
    pub accepted: usize,
    /// The refusals, as (position in the stage, code).
    pub refused: Vec<(usize, String)>,
}

impl Runner<'_> {
    /// The confirmed nonce of the account at `address`.
    fn nonce(&self, address: &str) -> Result<u64> {
        Ok(account_state(self.api, self.network, address)?.nonce)
    }

    /// Wait until the tip is above the one read now, reading it every [`NEW_BLOCK_TICK`] for at
    /// most `polls` polls ([`POLL`]); an error, and nothing posted, when none came.
    fn new_block(&self, stage: &str, address: &str, polls: u32) -> Result<()> {
        let from = self.tip(address)?;
        let ticks = u64::from(polls) * NEW_BLOCK_TICKS_PER_POLL;
        for _ in 0..ticks {
            (self.pause)(NEW_BLOCK_TICK);
            if self.tip(address)? > from {
                return Ok(());
            }
        }
        Err(Error(format!(
            "stage {stage}: no new block within {} s after the tip {from}: nothing was posted",
            u64::from(polls) * POLL.as_secs()
        )))
    }

    /// The height of the node's tip, read with the account at `address`.
    fn tip(&self, address: &str) -> Result<u32> {
        Ok(account_state(self.api, self.network, address)?.tip)
    }

    /// Wait until the node shows an attestation for each seated validator in `names`, asking every [`POLL`] and at
    /// most `polls` times again. The error names the validators still missing.
    fn attested(&self, stage: &'static str, names: &[String]) -> Result<AttestWait> {
        let started = Instant::now();
        let mut first: Option<Vec<String>> = None;
        let mut poll = 0;
        loop {
            let missing = unattested(self.api, self.network, names)?;
            let missing_first = first.get_or_insert_with(|| missing.clone()).clone();
            if missing.is_empty() {
                return Ok(AttestWait {
                    stage,
                    named: names.len(),
                    missing_first,
                    polls: poll,
                    elapsed: started.elapsed(),
                });
            }
            if poll >= self.polls {
                let shown = missing
                    .iter()
                    .take(20)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = missing.len().saturating_sub(20);
                let and_more = if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                };
                return Err(Error(format!(
                    "stage {stage} votes for {} validators and the node shows no attestation for {} of them after {} s: {shown}{and_more}",
                    names.len(),
                    missing.len(),
                    u64::from(self.polls) * POLL.as_secs(),
                )));
            }
            (self.pause)(POLL);
            poll += 1;
        }
    }

    /// Post `stage` in batches. A stage that votes first waits until the node shows every
    /// seated validator its votes name (see [`AttestWait`]); nothing else is waited for.
    pub fn post(&self, dev: &Devnet, stage: &Stage) -> Result<StageReport> {
        let names = stage.voted_names();
        if !names.is_empty() {
            (self.waited)(&self.attested(stage.name, &names)?);
        }
        let hrp = dev.hrp();
        let mut report = StageReport::default();
        let mut first = 0;
        for batch in stage.items.chunks(SUBMIT_LIMIT) {
            let bytes: Vec<Vec<u8>> = batch.iter().map(|item| item.tx.bytes().to_vec()).collect();
            let sent: Submitted = submit(self.api, self.network, &bytes)?;
            for item in batch {
                (self.report)(item, &item.sender.to_text(hrp));
            }
            report.accepted += sent.accepted.len();
            report.refused.extend(
                sent.invalid
                    .into_iter()
                    .map(|(at, code)| (first + at, code)),
            );
            first += batch.len();
        }
        Ok(report)
    }

    /// Wait until every sender of `stage` is confirmed up to its last nonce in it.
    pub fn confirm(&self, dev: &Devnet, stage: &Stage) -> Result<()> {
        self.confirm_within(dev, stage, self.polls)
    }

    /// Wait until the sender of one of `items` has the nonce of its transaction, giving up after
    /// `polls` polls: the index of the first that has. Used for swaps of one offer, of which a
    /// block carries at most one (the other is then spent).
    pub fn confirm_any(&self, dev: &Devnet, items: &[Planned], polls: u32) -> Result<usize> {
        for poll in 0..=polls {
            for (at, item) in items.iter().enumerate() {
                if self.nonce(&item.sender.to_text(dev.hrp()))? >= item.nonce {
                    return Ok(at);
                }
            }
            if poll < polls {
                (self.pause)(POLL);
            }
        }
        Err(Error(format!(
            "none of the {} transactions was in a block within {} s",
            items.len(),
            u64::from(polls) * POLL.as_secs()
        )))
    }

    /// [`Runner::confirm`] giving up after `polls` polls.
    pub fn confirm_within(&self, dev: &Devnet, stage: &Stage, polls: u32) -> Result<()> {
        let hrp = dev.hrp();
        let mut last: Vec<(String, u64)> = Vec::new();
        for item in &stage.items {
            let text = item.sender.to_text(hrp);
            match last.iter_mut().find(|(known, _)| *known == text) {
                Some((_, nonce)) => *nonce = (*nonce).max(item.nonce),
                None => last.push((text, item.nonce)),
            }
        }
        for poll in 0..=polls {
            let mut waiting = 0;
            for (address, nonce) in &last {
                if self.nonce(address)? < *nonce {
                    waiting += 1;
                }
            }
            if waiting == 0 {
                return Ok(());
            }
            if poll < polls {
                (self.pause)(POLL);
            }
        }
        Err(Error(format!(
            "stage {} was not confirmed within {} s",
            stage.name,
            u64::from(polls) * POLL.as_secs()
        )))
    }

    /// Post the negative set one transaction at a time and compare the refusal of each with the
    /// one it expects. A transaction that names a second refusal ([`Moved`]) is also right with it
    /// when the account it names has moved past its nonce: that is read once in
    /// [`SETTLE_EVERY`] transactions, after the answers it judges, so that a nonce read is never
    /// older than the answer (a pool refuses with the second code only once the nonce has moved).
    pub fn negative(&self, dev: &Devnet, stage: &Stage) -> Result<Vec<Verdict>> {
        let mut verdicts = Vec::with_capacity(stage.items.len());
        let mut open: Vec<(usize, Moved)> = Vec::new();
        for (at, item) in stage.items.iter().enumerate() {
            let bytes = vec![item.tx.bytes().to_vec()];
            (self.report)(item, &item.sender.to_text(dev.hrp()));
            let sent: Submitted = submit(self.api, self.network, &bytes)?;
            let got = sent.invalid.first().map(|(_, code)| code.clone());
            let accepted = !sent.accepted.is_empty();
            let got = if accepted {
                Some("accepted".to_owned())
            } else {
                got
            };
            if let Some(moved) = item.moved
                && got.as_deref() == Some(moved.code)
                && item.expect != Some(moved.code)
            {
                open.push((at, moved));
            }
            verdicts.push(Verdict {
                operation: item.operation(),
                expected: item.expect,
                got,
            });
            if open.len() >= SETTLE_EVERY || (at + 1 == stage.items.len() && !open.is_empty()) {
                self.settle(dev, &mut verdicts, &mut open)?;
            }
        }
        Ok(verdicts)
    }

    /// The verdicts in `open` whose account has moved past its nonce now expect the refusal they
    /// got.
    fn settle(
        &self,
        dev: &Devnet,
        verdicts: &mut [Verdict],
        open: &mut Vec<(usize, Moved)>,
    ) -> Result<()> {
        let mut read: Vec<(Address, u64)> = Vec::new();
        for (at, moved) in open.drain(..) {
            let nonce = match read.iter().find(|(a, _)| *a == moved.account) {
                Some((_, nonce)) => *nonce,
                None => {
                    let nonce = self.nonce(&moved.account.to_text(dev.hrp()))?;
                    read.push((moved.account, nonce));
                    nonce
                }
            };
            if nonce > moved.past {
                verdicts[at].expected = Some(moved.code);
            }
        }
        Ok(())
    }

    /// Run an edge stage: each confirmed phase is posted whole, must be admitted whole, and is
    /// confirmed; each refused phase is posted one transaction at a time. The verdicts are those
    /// of the refused phases, in order.
    pub fn edge(&self, dev: &Devnet, edge: &Edge) -> Result<Vec<Verdict>> {
        Ok(self.edge_measured(dev, edge)?.0)
    }

    /// [`Runner::edge`], and with the verdicts the blocks each awaited phase took: the tip before
    /// the wait and after it, as `(the phase's name, blocks)`.
    pub fn edge_measured(&self, dev: &Devnet, edge: &Edge) -> Result<(Vec<Verdict>, Measures)> {
        for (address, want) in &edge.assumes {
            let text = address.to_text(dev.hrp());
            let got = self.nonce(&text)?;
            if got != *want {
                return Err(Error(format!(
                    "{text} is at nonce {got}, the {} stage assumes {want}",
                    edge.name
                )));
            }
        }
        let mut verdicts = Vec::new();
        let mut measures = Vec::new();
        for phase in &edge.phases {
            match phase {
                Phase::Confirmed(stage) => {
                    let done = self.post(dev, stage)?;
                    if let Some((at, code)) = done.refused.first() {
                        return Err(Error(format!(
                            "the node refused transaction {at} of phase {} with {code}",
                            stage.name
                        )));
                    }
                    self.confirm(dev, stage)?;
                }
                Phase::Refused(stage) => verdicts.extend(self.negative(dev, stage)?),
                Phase::Pending(stage) => {
                    let done = self.post(dev, stage)?;
                    if let Some((at, code)) = done.refused.first() {
                        return Err(Error(format!(
                            "the node refused transaction {at} of phase {} with {code}",
                            stage.name
                        )));
                    }
                }
                Phase::Await(stage, polls) if stage.items.is_empty() => {
                    // No transaction to wait for: wait for the tip to move, so that what follows
                    // starts at the beginning of a block interval.
                    let address = edge
                        .assumes
                        .first()
                        .map(|(a, _)| a.to_text(dev.hrp()))
                        .ok_or_else(|| {
                            Error(format!(
                                "stage {}: no account to read the tip with",
                                stage.name
                            ))
                        })?;
                    self.new_block(stage.name, &address, *polls)?;
                }
                Phase::Await(stage, polls) => {
                    let first = stage.items.first().map(|i| i.sender.to_text(dev.hrp()));
                    let before = match &first {
                        Some(address) => Some(self.tip(address)?),
                        None => None,
                    };
                    self.confirm_within(dev, stage, *polls)?;
                    if let (Some(address), Some(before)) = (&first, before) {
                        let after = self.tip(address)?;
                        measures.push((stage.name, u64::from(after.saturating_sub(before))));
                    }
                }
            }
        }
        Ok((verdicts, measures))
    }

    /// Refuse a cast whose accounts have been used: a plan assumes every account starts at
    /// nonce 0, so a second run needs another seed.
    pub fn check_fresh(&self, dev: &Devnet, cast: &Cast, skip: usize) -> Result<()> {
        let hrp = dev.hrp();
        for wallet in cast.funded().into_iter().skip(skip) {
            let text = wallet.address.to_text(hrp);
            let nonce = self.nonce(&text)?;
            if nonce != 0 {
                return Err(Error(format!(
                    "{} ({text}) is at nonce {nonce}: this seed has been used, pick another with --seed",
                    wallet.label
                )));
            }
        }
        Ok(())
    }
}
