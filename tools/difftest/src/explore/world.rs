//! One node of the exploration: the state after the last block, and a ghost state for the
//! invariants.
//!
//! Blocks are applied with the real state machine: `State::apply_block` runs the rows of the
//! block validity table that read the state (height, parent, slot, producer, the transactions in
//! order through `heartwood_transactions::Handlers`, reward, economics hash, conservation), the
//! payout, the missed slots and the round start with the ranking, the seating and the enactment of
//! pending keys. The explorer only writes the header the rules require: the producer is the one
//! the state schedules for the slot, the reward and the economics hash are the figures of the
//! rules for that producer, the block id is a function of the height (so two paths to equal records
//! have equal digests). Every applied block is reverted with `State::revert_last_block` and the
//! result compared with the state before it (I6); a refused block must leave the state as it
//! was. The state key that deduplicates is the CSD-2 digest of the state.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::{BlockHeader, BlockId, economics_hash};
use heartwood_primitives::{Address, Amount, KeyId, Name};
use heartwood_state::block_state::apply_transactions;
use heartwood_state::digest::csd2;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::errors::{ApplyError, StateError};
use heartwood_state::finality::stall::Pause;
use heartwood_state::machine::BlockInput;
use heartwood_state::round_state::{RewardRules, plan_round, reward_for, round_of};
use heartwood_state::{ApplyContext, BlockScope, Ledger, State};
use heartwood_transactions::{Handlers, TxError};
use sha2::{Digest, Sha256};

use super::action::{Action, Role};
use super::build::{Factory, IssuedAuth};
use super::invariants::{self, Finding};
use super::universe::{BLOCK_TIME, GENESIS_HEIGHT, Universe};

/// A consensus-key update the ghost expects to be enacted.
#[derive(Debug, Clone)]
pub struct PendingKey {
    /// The validator.
    pub account: Address,
    /// The new key.
    pub key: KeyId,
    /// The block that carried the update.
    pub carried: u32,
    /// The height whose round start enacts it, by the explorer's own formula.
    pub due: u32,
}

/// What the explorer remembers beside the ledger.
#[derive(Debug, Clone, Default)]
pub struct Ghost {
    /// Every (name, account) a validator record has carried.
    pub ever_validator: BTreeMap<Name, Address>,
    /// The authorizations issued so far, oldest first.
    pub auths: Vec<IssuedAuth>,
    /// The authorizations whose claim succeeded: (holder, name, claimant, holder nonce).
    pub used: Vec<(u8, u8, u8, u64)>,
    /// The consensus-key updates not yet seen enacted.
    pub pending: Vec<PendingKey>,
}

/// A node of the search.
#[derive(Clone)]
pub struct World {
    /// The state after the last block.
    pub state: State,
    /// The CSD-2 height digest of the state (see [`World::key`]).
    digest: [u8; 32],
    /// The ghost state.
    pub ghost: Ghost,
    /// The steps from the genesis state, for a violation's trace.
    pub trace: Vec<String>,
}

/// What a block did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockVerdict {
    /// Every transaction was accepted; the kinds in order.
    Applied(Vec<&'static str>),
    /// The transaction at `index` was refused with `code`; the state is as it was.
    Refused {
        /// The position in the block.
        index: usize,
        /// The refusal code.
        code: String,
    },
    /// An action could not be made in this state (a claim with no authorization).
    NotEnabled,
}

fn state_digest(state: &State) -> Result<[u8; 32], String> {
    csd2(state)
        .map(|d| d.height_digest)
        .map_err(|e| format!("csd2: {e:?}"))
}

/// What the judgement of an error of the state machine is: a refusal of the block (the state is
/// as it was) or a finding.
enum Judged {
    Refused(usize, String),
    Found(Finding),
}

/// Sort an error of `apply_block` or of `apply_transactions`: a coded refusal of a transaction is
/// an ordinary refusal; a rule that finds the state broken, or a refusal of the block's own rows (the
/// explorer writes a header that satisfies them), is a finding; anything else is the explorer's
/// own error.
fn judge(error: ApplyError<TxError>, action: Option<&Action>) -> Result<Judged, String> {
    let what = || action.map_or(String::new(), |a| format!("{a:?}: "));
    match error {
        ApplyError::Transaction { index, error } => {
            if let Some(code) = error.code() {
                return Ok(Judged::Refused(index, code.to_string()));
            }
            match error {
                TxError::State(inner) if !matches!(inner, StateError::NotYetBuilt(_)) => {
                    Ok(Judged::Found(("SELF", format!("{}{inner:?}", what()))))
                }
                other => Err(format!("a transaction was not judged: {other:?}")),
            }
        }
        ApplyError::Refused(refusal) => Ok(Judged::Found((
            "BLOCK",
            format!("{}the block was refused: {refusal:?}", what()),
        ))),
        ApplyError::State(error) if !matches!(error, StateError::NotYetBuilt(_)) => {
            Ok(Judged::Found(("SELF", format!("{}{error:?}", what()))))
        }
        ApplyError::State(other) => Err(format!("apply: {other:?}")),
    }
}

impl World {
    /// The state after the genesis block.
    pub fn genesis(universe: &Universe) -> Result<World, String> {
        let state = universe.genesis_state()?;
        Ok(World {
            digest: state_digest(&state)?,
            state,
            ghost: Ghost::default(),
            trace: Vec::new(),
        })
    }

    /// The records.
    pub fn ledger(&self) -> &Ledger {
        self.state.ledger()
    }

    /// The height of the last block (1 is the genesis block).
    pub fn height(&self) -> u32 {
        self.state.height()
    }

    /// The key that deduplicates states: the CSD-2 height digest of the state (records, round,
    /// missed slots and the last block) and the ghost.
    pub fn key(&self) -> [u8; 32] {
        let ghost = format!(
            "{:?}|{:?}|{:?}|{:?}",
            self.ghost.ever_validator,
            self.ghost
                .auths
                .iter()
                .map(|a| (a.holder, a.name, a.claimant, a.holder_nonce))
                .collect::<Vec<_>>(),
            self.ghost.used,
            self.ghost.pending
        );
        let mut hasher = Sha256::new();
        hasher.update(self.digest);
        hasher.update(ghost.as_bytes());
        hasher.finalize().into()
    }

    /// The authorization `claimant` could use for `name` from `holder`, the newest first.
    pub fn auth_for(&self, holder: u8, name: u8, claimant: u8) -> Option<&IssuedAuth> {
        self.ghost
            .auths
            .iter()
            .rev()
            .find(|a| a.holder == holder && a.name == name && a.claimant == claimant)
    }

    /// Issue the off-chain authorization of `action` (an `Action::Authorize`).
    pub fn authorize(
        &self,
        factory: &Factory<'_>,
        action: &Action,
    ) -> Result<Option<World>, String> {
        let Action::Authorize {
            holder,
            name,
            claimant,
        } = *action
        else {
            return Err("not an authorization".to_string());
        };
        if self.ghost.auths.len() >= 2 {
            return Ok(None);
        }
        // Only a holder of the name has anything to authorize.
        let holds = self
            .ledger()
            .account(&factory.address(holder)?)
            .and_then(|a| a.name())
            .is_some_and(|held| {
                super::universe::NAMES.get(usize::from(name)) == Some(&held.as_str())
            });
        if !holds {
            return Ok(None);
        }
        let issued = factory.authorize(self.ledger(), holder, name, claimant)?;
        if self.ghost.auths.iter().any(|a| {
            (a.holder, a.name, a.claimant, a.holder_nonce)
                == (holder, name, claimant, issued.holder_nonce)
        }) {
            return Ok(None);
        }
        let mut next = self.clone();
        next.ghost.auths.push(issued);
        next.trace.push(format!("{action:?}"));
        Ok(Some(next))
    }

    /// The header of the next block with `transactions`: the producer the state schedules for the
    /// slot, the reward and the economics hash the rules give that producer.
    fn header(
        &self,
        universe: &Universe,
        height: u32,
        transactions: &[heartwood_crypto::transactions::Transaction<
            heartwood_crypto::transactions::types::Operation,
        >],
    ) -> Result<(BlockHeader, BlockId), String> {
        let params = universe.params(height);
        let rewards = RewardRules::from_params(params).map_err(|e| format!("rewards: {e:?}"))?;
        let economics =
            EconomicsRules::from_params(params).map_err(|e| format!("economics: {e:?}"))?;
        let seats = universe.profile.seats();
        let slot = height
            .checked_sub(GENESIS_HEIGHT)
            .ok_or("height below the genesis block")?;
        let timestamp = slot.checked_mul(BLOCK_TIME).ok_or("timestamp")?;
        // The round of the block: the state's own, or the one its snapshot makes (the block after
        // the genesis block of a network of one seat).
        let wanted = round_of(height, seats).map_err(|e| format!("{e:?}"))?;
        let planned;
        let round = if self.state.round().number() == wanted {
            self.state.round()
        } else {
            planned = plan_round(self.state.ledger(), wanted, params)
                .map_err(|e| format!("plan: {e:?}"))?;
            &planned
        };
        let producer = *round
            .scheduled(u64::from(slot))
            .ok_or("the round has no forging order")?;
        let reward = reward_for(round, &producer, &rewards).map_err(|e| format!("{e:?}"))?;
        let fees: Vec<Amount> = transactions
            .iter()
            .map(|t| Amount::new(t.unsigned().fee))
            .collect();
        let results = block_economics(&economics, producer, reward, &fees)
            .map_err(|e| format!("economics: {e:?}"))?;
        let hash = economics_hash(&results.results()).map_err(|e| format!("hash: {e:?}"))?;
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&height.to_le_bytes());
        id[4] = 0xb1;
        Ok((
            BlockHeader {
                version: 1,
                timestamp,
                height,
                previous_block: *self.state.tip().id.as_bytes(),
                number_of_transactions: u32::try_from(transactions.len())
                    .map_err(|e| e.to_string())?,
                total_fee: fees.iter().map(|f| f.units()).sum(),
                reward: reward.units(),
                payload_length: 0,
                payload_root: [0; 32],
                witness_root: [0; 32],
                economics_hash: hash,
                producer: *producer.as_bytes(),
                max_height_previously_forged: 0,
                max_height_prevoted: 0,
                validator_set_hash: [0; 32],
            },
            BlockId::from_bytes(id),
        ))
    }

    /// Apply a block of `actions` (transactions only). `Ok(Err(finding))` is a broken invariant;
    /// `Err(text)` is a harness error (a rule not built, an action that cannot be signed).
    ///
    /// A transaction after the first is signed against the records the earlier ones leave, which
    /// are made on a copy of the ledger; the block itself is then applied once, by the state.
    pub fn step_block(
        &self,
        universe: &Universe,
        factory: &Factory<'_>,
        actions: &[Action],
    ) -> Result<Result<(World, BlockVerdict), Finding>, String> {
        let height = self.height().checked_add(1).ok_or("height")?;
        let params = universe.params(height);
        let ctx = ApplyContext {
            height,
            params,
            scope: &universe.scope,
            policy: &universe.policy,
            slot: 0,
            finalized_height: None,
        };
        let mut transactions = Vec::with_capacity(actions.len());
        let mut auths = Vec::with_capacity(actions.len());
        // aheads[i]: the records after transaction i, for every transaction but the last.
        let mut aheads: Vec<Ledger> = Vec::new();
        for (index, action) in actions.iter().enumerate() {
            let auth = match *action {
                Action::Claim {
                    claimant,
                    name,
                    holder,
                } => self.auth_for(holder, name, claimant).cloned(),
                _ => None,
            };
            let basis = aheads.last().unwrap_or_else(|| self.ledger());
            let Some(transaction) = factory.build(action, basis, auth.as_ref())? else {
                return Ok(Ok((self.clone(), BlockVerdict::NotEnabled)));
            };
            if index + 1 < actions.len() {
                let mut ahead = basis.clone();
                ahead.begin_scope();
                let applied = apply_transactions(
                    &Handlers,
                    &ctx,
                    &mut ahead,
                    std::slice::from_ref(&transaction),
                    &mut BlockScope::plain(Pause::Free),
                );
                // The scope's image is not wanted; the copy is kept as it stands.
                drop(ahead.end_scope());
                if let Err(error) = applied {
                    return Ok(match judge(error, Some(action))? {
                        Judged::Refused(_, code) => {
                            Ok((self.clone(), BlockVerdict::Refused { index, code }))
                        }
                        Judged::Found(finding) => Err(finding),
                    });
                }
                aheads.push(ahead);
            }
            transactions.push(transaction);
            auths.push(auth);
        }
        let (header, id) = self.header(universe, height, &transactions)?;
        let input = BlockInput {
            header: &header,
            id,
            transactions: &transactions,
        };
        let mut next_state = self.state.clone();
        let applied =
            next_state.apply_block(&Handlers, params, &universe.scope, &universe.policy, &input);
        if let Err(error) = applied {
            // A refused block leaves the state exactly as it was.
            if next_state != self.state {
                return Ok(Err((
                    "I6",
                    format!("a refused block {height} changed the state ({error:?})"),
                )));
            }
            let failed = match &error {
                ApplyError::Transaction { index, .. } => actions.get(*index),
                _ => None,
            };
            return Ok(match judge(error, failed)? {
                Judged::Refused(index, code) => {
                    Ok((self.clone(), BlockVerdict::Refused { index, code }))
                }
                Judged::Found(finding) => Err(finding),
            });
        }
        let mut next = self.clone();
        next.state = next_state;
        // The checks that read one transaction's before and after.
        for (index, action) in actions.iter().enumerate() {
            let before = match index.checked_sub(1) {
                Some(previous) => aheads
                    .get(previous)
                    .ok_or("a ledger between transactions")?,
                None => self.ledger(),
            };
            let after = aheads.get(index).unwrap_or_else(|| next.state.ledger());
            if let Err(finding) = after_transaction(
                universe,
                &mut next.ghost,
                action,
                auths.get(index).and_then(Option::as_ref),
                before,
                after,
                height,
            )? {
                return Ok(Err(finding));
            }
        }
        next.digest = state_digest(&next.state)?;
        // I6: reverting the block with its undo record gives back exactly the state before it, by
        // its records and by its digest.
        let mut reverted = next.state.clone();
        reverted
            .revert_last_block()
            .map_err(|e| format!("revert: {e:?}"))?;
        if reverted != self.state || state_digest(&reverted)? != self.digest {
            return Ok(Err((
                "I6",
                format!("a revert of block {height} did not restore the previous state"),
            )));
        }
        next.trace.push(format!("{actions:?}"));
        if let Err(finding) = after_block(&mut next, params.active_validators.unwrap_or(4))? {
            return Ok(Err(finding));
        }
        Ok(Ok((
            next,
            BlockVerdict::Applied(actions.iter().map(Action::kind).collect()),
        )))
    }
}

/// The invariants that read one transaction's before and after, and the ghost's bookkeeping.
fn after_transaction(
    universe: &Universe,
    ghost: &mut Ghost,
    action: &Action,
    auth: Option<&IssuedAuth>,
    before: &Ledger,
    after: &Ledger,
    height: u32,
) -> Result<Result<(), Finding>, String> {
    let account = |who: u8| {
        universe
            .accounts
            .get(usize::from(who))
            .copied()
            .ok_or("account")
    };
    match *action {
        Action::Claim {
            claimant,
            name,
            holder,
        } => {
            let auth = auth.ok_or("a claim without its authorization")?;
            let claimant_address = account(claimant)?;
            let holder_address = account(holder)?;
            let nonce = |ledger: &Ledger, address: &Address| {
                ledger.account(address).map_or(0, |a| a.nonce())
            };
            let key = (holder, name, claimant, auth.holder_nonce);
            let used = ghost.used.contains(&key);
            if let Err(f) = invariants::i5_authorization(
                auth.holder_nonce,
                nonce(before, &holder_address),
                used,
            ) {
                return Ok(Err(f));
            }
            if let Err(f) = invariants::i4_claim(
                nonce(before, &claimant_address),
                nonce(after, &claimant_address),
            ) {
                return Ok(Err(f));
            }
            let text = Name::new(
                super::universe::NAMES
                    .get(usize::from(name))
                    .ok_or("name")?,
            )
            .map_err(|e| format!("{e:?}"))?;
            if let Err(f) = invariants::i7_claim_record(
                before.names().get(&text),
                after.names().get(&text),
                height,
                &claimant_address,
            ) {
                return Ok(Err(f));
            }
            ghost.used.push(key);
        }
        Action::ValidatorUpdate {
            who,
            role: Role::Consensus,
            key,
        } => {
            let address = account(who)?;
            let pending = after
                .validators()
                .get(&address)
                .and_then(|r| r.keys.pending_consensus.as_ref().map(|(k, _)| k.key_id()));
            let wanted = universe.key(key)?.id;
            if pending != Some(wanted) {
                return Ok(Err((
                    "I9",
                    format!(
                        "an accepted consensus update left pending {pending:?}, not {wanted:?}"
                    ),
                )));
            }
            ghost.pending.push(PendingKey {
                account: address,
                key: wanted,
                carried: height,
                due: invariants::due_height(height, u32::from(universe.profile.seats())),
            });
        }
        _ => {}
    }
    Ok(Ok(()))
}

/// The invariants that read the state after a block.
fn after_block(world: &mut World, seats: u8) -> Result<Result<(), Finding>, String> {
    for record in world.state.ledger().validators().iter() {
        world
            .ghost
            .ever_validator
            .insert(record.name.clone(), record.account);
    }
    let ledger = world.state.ledger();
    let checks: [Result<(), Finding>; 7] = [
        invariants::i1_names(ledger),
        invariants::i2_validators_do_not_vote(ledger),
        invariants::i3_validator_names(ledger, &world.ghost.ever_validator),
        invariants::i8_conservation(ledger, world.state.height()),
        invariants::i9_key_index(ledger),
        invariants::state_checks(ledger, seats),
        world
            .state
            .check()
            .map_err(|e| ("SELF", format!("state check: {e:?}"))),
    ];
    for check in checks {
        if let Err(finding) = check {
            return Ok(Err(finding));
        }
    }
    match invariants::i9_pending(ledger, &world.ghost, world.state.height()) {
        Err(finding) => return Ok(Err(finding)),
        Ok(done) => {
            for position in done.into_iter().rev() {
                world.ghost.pending.remove(position);
            }
        }
    }
    Ok(Ok(()))
}
