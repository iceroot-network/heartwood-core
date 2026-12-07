//! The body of the genesis block: the requests of a profile, judged in the order of
//! `genesis.md` (Body, Order of the checks) and assembled into the four groups.
//!
//! The order of the builder's checks, which differs from the block's only where the builder cannot
//! see a transaction before it has read all of them: the types of every request (the decoder, with
//! the genesis rules), the issuance lines, the supply sum, the fees, the order within each group,
//! the nonces, the names, the keys against one another and against the exclusion list, the
//! signatures and the proofs of possession, and last the validator count.

use std::collections::{HashMap, HashSet};

use heartwood_primitives::asset::ROOT_GENESIS_SUPPLY;
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, Sampling, VerifyOutcome, selftest,
};
use heartwood_primitives::{Address, Amount, AnyPublicKey, KeyId, KeyRole};

use super::distribution::keys_of;
use super::{
    Context, DistributionSpec, GenesisError, GenesisInputs, KeyExclusionList, SignedTransaction,
};
use crate::blocks::{BodyEntry, BuiltBlock, build_genesis_block};
use crate::transactions::builders::{BuildError, assemble_genesis, genesis_issue};
use crate::transactions::registry::OperationKind;
use crate::transactions::types::{BodyError, GenesisIssue, Operation};
use crate::transactions::{Authentication, Transaction, VerifyError};

type Tx = Transaction<Operation>;

/// The requests a profile makes: the issuance lines and the signed transactions of groups 2 to 4.
pub(crate) struct Requests {
    /// The recipients of the issuance and their amounts, in any order.
    pub(crate) lines: Vec<(Address, Amount)>,
    /// `MULTISIG_REGISTER`, group 2.
    pub(crate) conversions: Vec<Tx>,
    /// `NAME_REGISTER`, group 3.
    pub(crate) names: Vec<Tx>,
    /// `VALIDATOR_REGISTER`, group 4.
    pub(crate) validators: Vec<Tx>,
}

fn build_error(error: BuildError) -> GenesisError {
    GenesisError::refused(error.code().unwrap_or("encode_failed"), error.to_string())
}

/// Read the signed bytes of one request under the genesis rules and require the kind of its slot.
fn decode_request(
    context: &Context,
    request: &SignedTransaction,
    slot: &str,
    index: usize,
    kind: OperationKind,
) -> Result<Tx, GenesisError> {
    let tx = Tx::decode(&request.0, &context.rules)
        .map_err(|error| GenesisError::refused(error.code(), format!("{slot}[{index}]")))?;
    let found = tx.unsigned().operation.kind();
    if found == OperationKind::GenesisIssue {
        // The issuance records are made from the profile's lines; none is taken as a request.
        return Err(GenesisError::refused(
            "genesis_type_not_allowed",
            format!("{slot}[{index}] is an issuance record"),
        ));
    }
    if found != kind {
        return Err(GenesisError::refused(
            "genesis_order",
            format!(
                "{slot}[{index}] is a {} where a {} belongs",
                found.name(),
                kind.name()
            ),
        ));
    }
    Ok(tx)
}

/// The requests of the distribution profile: the pools and lines as the issuance, and the signed
/// inputs read by their slots.
pub(crate) fn distribution_requests(
    spec: &DistributionSpec,
    inputs: &GenesisInputs,
    context: &Context,
) -> Result<Requests, GenesisError> {
    let pools = spec
        .pools
        .iter()
        .map(|pool| (Address::from_bytes(pool.account), Amount::new(pool.amount)));
    let lines = spec.lines.iter().map(|line| {
        (
            Address::from_bytes(line.recipient),
            Amount::new(line.amount),
        )
    });
    let read = |list: &[SignedTransaction], slot: &str, kind: OperationKind| {
        (list.iter().enumerate())
            .map(|(index, request)| decode_request(context, request, slot, index, kind))
            .collect::<Result<Vec<Tx>, GenesisError>>()
    };
    let registrations: Vec<SignedTransaction> = inputs
        .validator_requests
        .iter()
        .map(|request| request.0.clone())
        .collect();
    Ok(Requests {
        lines: pools.chain(lines).collect(),
        conversions: read(
            &inputs.pool_conversions,
            "pool_conversions",
            OperationKind::MultisigRegister,
        )?,
        names: read(&inputs.names, "names", OperationKind::NameRegister)?,
        validators: read(
            &registrations,
            "validator_requests",
            OperationKind::ValidatorRegister,
        )?,
    })
}

/// The issuance records of `lines`: sorted by recipient, one record per most-lines-that-fit.
fn issuance(context: &Context, lines: &[(Address, Amount)]) -> Result<Vec<Tx>, GenesisError> {
    let mut sorted = lines.to_vec();
    sorted.sort_by_key(|(recipient, _)| *recipient);
    for (index, (recipient, amount)) in sorted.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|at| sorted.get(at));
        if previous.is_some_and(|(before, _)| before >= recipient) {
            return Err(GenesisError::refused(
                "not_increasing",
                "an address is issued to twice",
            ));
        }
        if *amount == Amount::ZERO {
            return Err(GenesisError::refused(
                "amount_zero",
                "an issuance line of 0",
            ));
        }
    }
    let supply = sorted
        .iter()
        .try_fold(0_u128, |sum, (_, amount)| sum.checked_add(amount.units()))
        .ok_or_else(|| GenesisError::refused("amount_overflow", "the issuance sum"))?;
    if supply != ROOT_GENESIS_SUPPLY.units() {
        return Err(GenesisError::refused(
            "genesis_supply",
            format!(
                "the lines add up to {supply} base units, not {}",
                ROOT_GENESIS_SUPPLY.units()
            ),
        ));
    }
    let per_record = usize::try_from(GenesisIssue::max_lines(context.max_transaction_bytes))
        .unwrap_or(usize::MAX)
        .max(1);
    sorted
        .chunks(per_record)
        .map(|chunk| {
            let unsigned = genesis_issue(chunk, &context.rules).map_err(build_error)?;
            assemble_genesis(&unsigned, &context.rules).map_err(build_error)
        })
        .collect()
}

/// The fee, the order of senders and the nonces of groups 2 to 4.
fn check_groups(groups: [&mut Vec<Tx>; 3]) -> Result<(), GenesisError> {
    for group in groups.iter() {
        if let Some(tx) = group.iter().find(|tx| tx.unsigned().fee != 0) {
            return Err(GenesisError::refused(
                "genesis_fee",
                format!("a {} with a fee", tx.type_name()),
            ));
        }
    }
    for group in groups {
        group.sort_by_key(|tx| tx.unsigned().sender);
        if group
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.unsigned().sender >= b.unsigned().sender))
        {
            return Err(GenesisError::refused(
                "genesis_order",
                "two transactions of one group have the same sender",
            ));
        }
    }
    Ok(())
}

fn check_nonces(body: &[&Tx]) -> Result<(), GenesisError> {
    let mut next: HashMap<[u8; 32], u64> = HashMap::new();
    for tx in body {
        let expected = next.entry(tx.unsigned().sender).or_insert(1);
        if tx.unsigned().nonce != *expected {
            return Err(GenesisError::refused(
                "bad_nonce",
                format!(
                    "a {} with nonce {}, expected {expected}",
                    tx.type_name(),
                    tx.unsigned().nonce
                ),
            ));
        }
        *expected = expected.saturating_add(1);
    }
    Ok(())
}

fn check_names(context: &Context, body: &[&Tx]) -> Result<(), GenesisError> {
    let mut taken: HashSet<&str> = HashSet::new();
    let mut holders: HashSet<[u8; 32]> = HashSet::new();
    for tx in body {
        let sender = tx.unsigned().sender;
        let name = match &tx.unsigned().operation {
            Operation::NameRegister(name) => Some(name.as_str()),
            Operation::ValidatorRegister(registration) => match &registration.name {
                Some(name) if holders.contains(&sender) => {
                    return Err(GenesisError::refused(
                        "name_given_but_held",
                        format!("the validator {name} already holds a name"),
                    ));
                }
                Some(name) => Some(name.as_str()),
                None if holders.contains(&sender) => None,
                None => {
                    return Err(GenesisError::refused(
                        "name_missing",
                        "a validator with no name and no name held",
                    ));
                }
            },
            _ => None,
        };
        let Some(name) = name else { continue };
        crate::validation::names::check_name(name, &context.names, true)
            .map_err(|error| GenesisError::refused(error.code(), name.to_owned()))?;
        if !taken.insert(name) {
            return Err(GenesisError::refused("name_taken", name.to_owned()));
        }
        holders.insert(sender);
    }
    Ok(())
}

/// The key index as the block builds it, with the rows of `operations.md` section 6 that the
/// block's own transactions can meet.
#[derive(Default)]
struct KeyBook {
    account: HashSet<KeyId>,
    member: HashSet<KeyId>,
    consensus: HashSet<KeyId>,
    node: HashSet<KeyId>,
}

impl KeyBook {
    fn server(&self, id: &KeyId) -> bool {
        self.consensus.contains(id) || self.node.contains(id)
    }

    fn introduce(&mut self, tx: &Tx) -> Result<(), GenesisError> {
        let carried = tx.carried_key().map(AnyPublicKey::key_id);
        if let Some(id) = carried {
            if self.server(&id) {
                return Err(GenesisError::refused(
                    "key_is_validator_key",
                    "an account key",
                ));
            }
            if !self.account.insert(id) {
                return Err(GenesisError::refused("key_in_use", "an account key"));
            }
        }
        match &tx.unsigned().operation {
            Operation::MultisigRegister(registration) => {
                for key in &registration.members {
                    let id = key.key_id();
                    if self.server(&id) {
                        return Err(GenesisError::refused(
                            "key_is_validator_key",
                            "a member key",
                        ));
                    }
                    if Some(id) == carried {
                        return Err(GenesisError::refused(
                            "key_equals_account_key",
                            "a member key",
                        ));
                    }
                    if self.account.contains(&id) {
                        return Err(GenesisError::refused("key_in_use", "a member key"));
                    }
                    self.member.insert(id);
                }
                // The conversion replaces the account's key by its members (`operations.md`,
                // section 6): the carried key leaves the key index, so a later request may name it
                // again. A server membership or a member membership of the key stays.
                if let Some(id) = carried {
                    self.account.remove(&id);
                }
            }
            Operation::ValidatorRegister(registration) => {
                registration
                    .check_distinct_keys()
                    .map_err(|error| GenesisError::refused(error.code(), "a validator's keys"))?;
                let consensus = registration.consensus.key.key_id();
                let node = registration.node.key.key_id();
                let consensus_used = self.account.contains(&consensus)
                    || self.member.contains(&consensus)
                    || self.server(&consensus);
                if consensus_used {
                    return Err(GenesisError::refused("key_in_use", "a consensus key"));
                }
                // Validators may share a node key; no other membership may hold it.
                if self.account.contains(&node)
                    || self.member.contains(&node)
                    || self.consensus.contains(&node)
                {
                    return Err(GenesisError::refused("key_in_use", "a node key"));
                }
                self.consensus.insert(consensus);
                self.node.insert(node);
            }
            _ => {}
        }
        Ok(())
    }
}

fn check_exclusions(
    list: &KeyExclusionList,
    lines: &[(Address, Amount)],
    body: &[&Tx],
) -> Result<(), GenesisError> {
    let key_ids: HashSet<&[u8; 32]> = list.key_ids.iter().collect();
    let addresses: HashSet<&[u8; 32]> = list.addresses.iter().collect();
    let refused = |what: &str| GenesisError::refused("excluded_key", what.to_owned());
    if lines
        .iter()
        .any(|(recipient, _)| addresses.contains(recipient.as_bytes()))
    {
        return Err(refused("an allocation address"));
    }
    let key_excluded = |key: &AnyPublicKey| {
        key_ids.contains(&key.key_id().0)
            || addresses.contains(Address::from_public_key(key).as_bytes())
    };
    for tx in body {
        if addresses.contains(&tx.unsigned().sender) {
            return Err(refused("a sender address"));
        }
        if keys_of(tx).into_iter().any(key_excluded) {
            return Err(refused("a key of the exclusion list"));
        }
    }
    Ok(())
}

/// The refusal a proof of possession's outcome makes, or none: a wrong proof is `bad_proof`, and a
/// verifier that could not judge is `verifier_unavailable`, as for a witness.
fn proof_verdict(outcome: VerifyOutcome, name: &str) -> Result<(), GenesisError> {
    match outcome {
        VerifyOutcome::Accepted => Ok(()),
        VerifyOutcome::Rejected => Err(GenesisError::refused(BodyError::BadProof.code(), name)),
        VerifyOutcome::Unavailable => Err(GenesisError::refused("verifier_unavailable", name)),
    }
}

/// Every signature and proof of possession of the body under the ceremony id.
fn check_signatures(context: &Context, body: &[&Tx]) -> Result<(), GenesisError> {
    if !heartwood_primitives::mldsa::self_test_has_passed() {
        selftest::run().map_err(|error| {
            GenesisError::refused(
                "verifier_unavailable",
                format!("the self-test failed: {error:?}"),
            )
        })?;
    }
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };
    let mut records: HashMap<[u8; 32], Authentication> = HashMap::new();
    for tx in body {
        let unsigned = tx.unsigned();
        let record = if unsigned.nonce == 1 {
            Authentication::from_carried_key(tx)
        } else {
            records.get(&unsigned.sender).cloned()
        };
        let Some(record) = record else {
            return Err(GenesisError::refused(
                "bad_nonce",
                "a sender with no key on record",
            ));
        };
        tx.verify_witness(&record, &context.scope, &policy)
            .map_err(|error| match error {
                VerifyError::WitnessMembers => {
                    GenesisError::refused("witness_members", tx.type_name())
                }
                VerifyError::BadSignature { member } => GenesisError::refused(
                    "bad_signature",
                    format!("{}, member {member}", tx.type_name()),
                ),
                VerifyError::Unavailable => {
                    GenesisError::refused("verifier_unavailable", tx.type_name())
                }
            })?;
        match &unsigned.operation {
            Operation::ValidatorRegister(registration) => {
                let proofs = [
                    (KeyRole::Consensus, &registration.consensus),
                    (KeyRole::Node, &registration.node),
                ];
                for (role, proven) in proofs {
                    let outcome = proven.verify_outcome(
                        &policy,
                        role,
                        &unsigned.sender,
                        unsigned.nonce,
                        &context.scope,
                    );
                    proof_verdict(outcome, tx.type_name())?;
                }
            }
            Operation::MultisigRegister(registration) => {
                records.insert(
                    unsigned.sender,
                    Authentication::Multisig {
                        threshold: registration.threshold,
                        members: registration.members.clone(),
                    },
                );
                continue;
            }
            _ => {}
        }
        if unsigned.nonce == 1 {
            records.insert(unsigned.sender, record);
        }
    }
    Ok(())
}

/// Judge `requests` and assemble the genesis block: the issuance records, then the conversions, the
/// names and the validator registrations, each group in ascending order of sender.
pub(crate) fn assemble(
    context: &Context,
    mut requests: Requests,
    excluded: Option<&KeyExclusionList>,
) -> Result<BuiltBlock, GenesisError> {
    let records = issuance(context, &requests.lines)?;
    check_groups([
        &mut requests.conversions,
        &mut requests.names,
        &mut requests.validators,
    ])?;
    let body: Vec<&Tx> = records
        .iter()
        .chain(&requests.conversions)
        .chain(&requests.names)
        .chain(&requests.validators)
        .collect();
    let signed: Vec<&Tx> = body.iter().skip(records.len()).copied().collect();
    check_nonces(&signed)?;
    check_names(context, &signed)?;
    let mut book = KeyBook::default();
    for tx in &signed {
        book.introduce(tx)?;
    }
    if let Some(list) = excluded {
        check_exclusions(list, &requests.lines, &signed)?;
    }
    check_signatures(context, &signed)?;
    if requests.validators.len() != usize::from(context.active_validators) {
        return Err(GenesisError::refused(
            "genesis_validator_count",
            format!(
                "{} validator registrations, activeValidators is {}",
                requests.validators.len(),
                context.active_validators
            ),
        ));
    }
    let entries: Vec<BodyEntry<'_>> = body
        .iter()
        .map(|tx| BodyEntry {
            id: tx.id().0,
            transaction: tx.bytes(),
            witness: tx.witness_bytes(),
        })
        .collect();
    Ok(build_genesis_block(context.ceremony, &entries)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(result: Result<(), GenesisError>) -> Option<&'static str> {
        result.err().map(|error| error.code())
    }

    #[test]
    fn a_proof_outcome_makes_the_refusal_that_says_whose_fault_it_is() {
        assert_eq!(code(proof_verdict(VerifyOutcome::Accepted, "T")), None);
        assert_eq!(
            code(proof_verdict(VerifyOutcome::Rejected, "T")),
            Some("bad_proof")
        );
        assert_eq!(
            code(proof_verdict(VerifyOutcome::Unavailable, "T")),
            Some("verifier_unavailable")
        );
    }
}
