//! CSD-2: the canonical state digest (`docs/spec/state.md`, CSD-2).
//!
//! Group ID2-G. A digest at one height is built from eight named sections in a fixed order
//! (blocks, supply, rounds, missed, accounts, validators, key_index, names), a hash per section, a
//! hash per height and a running hash over heights. From the lift of a chain whose milestone values
//! set `finality.fieldsFrom` a ninth section, `finality`, follows the eight: its payload is the hash
//! of the tally record ([`crate::tally_glue`]). Below the lift, and at every height of a chain
//! without the key, the height digest is the one of the eight sections, byte for byte. On a chain
//! whose first milestone entry also sets `finality.rulesFrom` a tenth section, `finality-rules`,
//! follows the ninth from the lift: its payload is the hash of the rules record
//! ([`crate::finality::RulesState::record`]). Every other chain has no tenth section, not even
//! empty.
//!
//! The three hash functions are fixed by the specification; the section payloads
//! ([`section_payloads`]) follow its layout field by field and are checked against its worked
//! example and, state by state, against the payloads of the reference model (`tools/idref`,
//! `vectors/id` class I12), and the finality section against the finality reference's vectors.
//!
//! Nothing here reads a clock or a store: the digest is a pure function of the [`State`]. Lists
//! are written in the order the records are kept in (every map is ordered), and a record is
//! written as the specification gives it, not as it is stored (the stored form is
//! [`crate::persist`]'s).

use heartwood_crypto::utils::bytes::Writer;
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{Address, Amount, AssetId, Name};

use crate::accounts::{Account, AuthRecord};
use crate::assets::registry::AssetRegistry;
use crate::errors::StateError;
use crate::escrow::{Escrow, EscrowKind};
use crate::key_index::KeyIndex;
use crate::ledger::Ledger;
use crate::machine::State;
use crate::names::NameRegistry;
use crate::round_state::{MissedSlot, RoundState};
use crate::supply::SupplyLedger;
use crate::validators::{ValidatorRecord, ValidatorSet};

/// The sections, in the order of the digest.
pub const SECTION_NAMES: [&str; 8] = [
    "blocks",
    "supply",
    "rounds",
    "missed",
    "accounts",
    "validators",
    "key_index",
    "names",
];

/// The name of the ninth section, written from the lift only.
pub const FINALITY_SECTION: &str = "finality";

/// The name of the tenth section, written from the lift of a chain that enforces finality only.
pub const FINALITY_RULES_SECTION: &str = "finality-rules";

/// The name of the eleventh section, written from the block at which `seedbed.assets` takes effect.
pub const ASSETS_SECTION: &str = "assets";

/// The name of the twelfth section, written from the block at which `seedbed.timeLocks` takes
/// effect.
pub const ESCROW_SECTION: &str = "escrow";

/// The digest of the state at one height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csd2 {
    /// The height of the state.
    pub height: u32,
    /// The hash of each section, in the order of [`SECTION_NAMES`].
    pub section_hashes: [[u8; 32]; 8],
    /// The hash of the finality section, at a height at or above the lift; `None` below it and on
    /// a chain without the finality fields key.
    pub finality: Option<[u8; 32]>,
    /// The hash of the finality-rules section, at a height at or above the lift of a chain that
    /// enforces finality; `None` everywhere else.
    pub finality_rules: Option<[u8; 32]>,
    /// The hash of the `assets` section, at every height from the block at which the asset layer
    /// takes effect; `None` before it.
    pub assets: Option<[u8; 32]>,
    /// The hash of the `escrow` section, from the block at which the escrow takes effect.
    pub escrow: Option<[u8; 32]>,
    /// The hash over the height and the section hashes.
    pub height_digest: [u8; 32],
}

/// The binary payload of each section of `state`, in the order of [`SECTION_NAMES`].
///
/// Fails only when the state cannot be written in the digest's forms: a count that does not fit
/// its field, or a ROOT record without its subtotals (an invariant the state keeps).
pub fn section_payloads(state: &State) -> Result<[Vec<u8>; 8], StateError> {
    eight_payloads(state, ledger_sections(state.ledger())?)
}

/// The eight payloads of `state`, the three that a ledger determines taken from `sections` (the
/// result of [`ledger_sections`] for the state's ledger), so that a caller that needs the other two
/// ledger sections as well builds each of the five once.
fn eight_payloads(state: &State, sections: LedgerSections) -> Result<[Vec<u8>; 8], StateError> {
    let ledger = state.ledger();
    let LedgerSections {
        supply,
        accounts,
        key_index,
        ..
    } = sections;
    Ok([
        blocks_payload(state),
        supply,
        rounds_payload(state.round())?,
        missed_payload(state.missed())?,
        accounts,
        validators_payload(ledger.validators())?,
        key_index,
        names_payload(ledger.names())?,
    ])
}

/// The payloads of the sections that a ledger alone determines: `supply`, `accounts`, `key_index`
/// and, once the asset layer exists, `assets` (`None` before it). The whole-state digest takes these
/// from here, so a harness that builds a ledger judges the same bytes the node does. The `escrow`
/// section follows from the escrow's own group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerSections {
    /// The `supply` payload.
    pub supply: Vec<u8>,
    /// The `accounts` payload.
    pub accounts: Vec<u8>,
    /// The `key_index` payload.
    pub key_index: Vec<u8>,
    /// The `assets` payload, when the ledger holds the asset layer.
    pub assets: Option<Vec<u8>>,
    /// The `escrow` payload, when the ledger holds the escrow.
    pub escrow: Option<Vec<u8>>,
}

impl LedgerSections {
    /// The section hashes of these payloads, in the order `supply`, `accounts`, `key_index`,
    /// `assets`, `escrow` (the last two `None` where the section is absent).
    pub fn hashes(&self) -> [Option<[u8; 32]>; 5] {
        [
            Some(section_hash("supply", &self.supply)),
            Some(section_hash("accounts", &self.accounts)),
            Some(section_hash("key_index", &self.key_index)),
            self.assets
                .as_ref()
                .map(|payload| section_hash(ASSETS_SECTION, payload)),
            self.escrow
                .as_ref()
                .map(|payload| section_hash(ESCROW_SECTION, payload)),
        ]
    }
}

/// The section payloads of `ledger`: what [`section_payloads`] calls for the sections a ledger
/// determines.
pub fn ledger_sections(ledger: &Ledger) -> Result<LedgerSections, StateError> {
    Ok(LedgerSections {
        supply: supply_payload(ledger.supply())?,
        accounts: accounts_payload(ledger)?,
        key_index: key_index_payload(ledger.key_index())?,
        assets: ledger.assets().map(assets_payload).transpose()?,
        escrow: ledger.escrow().map(escrow_payload).transpose()?,
    })
}

/// The `escrow` payload: `u32 count`, then per open entry ascending by id `[32] id ‖ u8 kind (0 time
/// lock, 1 hash lock) ‖ [32] asset ‖ u128 amount ‖ [32] sender ‖ [32] recipient ‖` for a time lock
/// `u32 unlock_slot`, for a hash lock `[32] hash_lock ‖ u32 expiry_height`; then `u32 m` and per
/// asset ascending `[32] asset ‖ u128 total`.
pub fn escrow_payload(escrow: &Escrow) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(escrow.len())?);
    for (id, entry) in escrow.iter() {
        writer.bytes(id.as_bytes());
        writer.u8(match entry.kind {
            EscrowKind::TimeLock { .. } => 0,
            EscrowKind::Htlc { .. } => 1,
        });
        writer.bytes(entry.asset.as_bytes());
        writer.bytes(&entry.amount.to_le_bytes());
        writer.bytes(entry.sender.as_bytes());
        writer.bytes(entry.recipient.as_bytes());
        match entry.kind {
            EscrowKind::TimeLock { unlock_slot } => writer.u32_le(unlock_slot),
            EscrowKind::Htlc {
                hash_lock,
                expiry_height,
            } => {
                writer.bytes(&hash_lock);
                writer.u32_le(expiry_height);
            }
        }
    }
    writer.u32_le(count(escrow.totals().count())?);
    for (asset, total) in escrow.totals() {
        writer.bytes(asset.as_bytes());
        writer.bytes(&total.to_le_bytes());
    }
    Ok(writer.into_vec())
}

/// The `assets` payload: `u32 count`, then per native asset ascending by AssetID the id and the
/// record's bytes ([`crate::assets::record::AssetRecord::put_body`]). ROOT is not in it.
pub fn assets_payload(registry: &AssetRegistry) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(registry.len())?);
    for (id, record) in registry.iter() {
        writer.bytes(id.as_bytes());
        record.put_body(&mut writer);
    }
    Ok(writer.into_vec())
}

fn count(length: usize) -> Result<u32, StateError> {
    u32::try_from(length)
        .map_err(|_| StateError::Invariant("a list is longer than the digest can count"))
}

fn small_count(length: usize) -> Result<u8, StateError> {
    u8::try_from(length).map_err(|_| StateError::Invariant("a list is longer than 255 entries"))
}

fn put_amount(writer: &mut Writer, amount: Amount) {
    writer.bytes(&amount.to_le_bytes());
}

/// `u8 len ‖ bytes`, or `00` for none.
fn put_name(writer: &mut Writer, name: Option<&Name>) {
    match name {
        Some(name) => writer.bytes(&name.encode()),
        None => writer.u8(0),
    }
}

fn blocks_payload(state: &State) -> Vec<u8> {
    let tip = state.tip();
    let mut writer = Writer::with_capacity(40);
    writer.u32_le(tip.height);
    writer.bytes(tip.id.as_bytes());
    writer.u32_le(tip.timestamp);
    writer.into_vec()
}

fn supply_payload(supply: &SupplyLedger) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(supply.iter().count())?);
    for (asset, counters) in supply.iter() {
        writer.bytes(asset.as_bytes());
        put_amount(&mut writer, counters.issued);
        put_amount(&mut writer, counters.burned);
        put_amount(&mut writer, counters.migrated_out);
        put_amount(&mut writer, counters.hosted);
        match (asset.is_root(), &counters.root) {
            (true, Some(root)) => {
                put_amount(&mut writer, root.block_rewards);
                put_amount(&mut writer, root.burned_fees);
                put_amount(&mut writer, root.donations);
            }
            (false, None) => {}
            (true, None) => return Err(StateError::Invariant("ROOT has no subtotals")),
            (false, Some(_)) => {
                return Err(StateError::Invariant(
                    "an asset other than ROOT has subtotals",
                ));
            }
        }
    }
    Ok(writer.into_vec())
}

fn rounds_payload(round: &RoundState) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(round.number());
    writer.u32_le(count(round.seated().len())?);
    for account in round.seated() {
        writer.bytes(account.as_bytes());
    }
    writer.u32_le(count(round.order().len())?);
    for account in round.order() {
        writer.bytes(account.as_bytes());
    }
    // Only validators that produced a block in the round, ascending by account.
    let produced: Vec<(&Address, u32)> = round
        .produced()
        .iter()
        .filter(|(_, blocks)| **blocks > 0)
        .map(|(account, blocks)| (account, *blocks))
        .collect();
    writer.u32_le(count(produced.len())?);
    for (account, blocks) in produced {
        writer.bytes(account.as_bytes());
        writer.u32_le(blocks);
    }
    Ok(writer.into_vec())
}

fn missed_payload(missed: &[MissedSlot]) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(missed.len())?);
    for slot in missed {
        writer.u32_le(slot.start_time);
        writer.bytes(slot.account.as_bytes());
    }
    Ok(writer.into_vec())
}

/// `00`, `01 ‖ kid`, `02 ‖ kid ‖ kid` or `03 ‖ u8 threshold ‖ u8 n ‖ n × kid`.
fn put_auth(writer: &mut Writer, auth: &AuthRecord) -> Result<(), StateError> {
    match auth {
        AuthRecord::None => writer.u8(0),
        AuthRecord::Key(key) => {
            writer.u8(1);
            writer.bytes(&key.key_id().0);
        }
        AuthRecord::KeyAndSecond { account, second } => {
            writer.u8(2);
            writer.bytes(&account.key_id().0);
            writer.bytes(&second.key_id().0);
        }
        AuthRecord::Multisig { threshold, members } => {
            writer.u8(3);
            writer.u8(*threshold);
            writer.u8(small_count(members.len())?);
            for member in members {
                writer.bytes(&member.key_id().0);
            }
        }
    }
    Ok(())
}

/// `u8 n ‖ n × (name ‖ u16 basis_points)`, or `00` for none.
fn put_vote(writer: &mut Writer, account: &Account) -> Result<(), StateError> {
    match account.vote() {
        Some(entries) if !entries.is_empty() => {
            writer.u8(small_count(entries.len())?);
            for entry in entries {
                put_name(writer, Some(&entry.validator));
                writer.u16_le(entry.basis_points);
            }
        }
        _ => writer.u8(0),
    }
    Ok(())
}

fn accounts_payload(ledger: &Ledger) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    let accounts: Vec<&Account> = ledger
        .accounts()
        .iter()
        .map(|(_, account)| account)
        .filter(|account| account.exists())
        .collect();
    writer.u32_le(count(accounts.len())?);
    for account in accounts {
        writer.bytes(account.address().as_bytes());
        writer.u64_le(account.nonce());
        // Balances ascend by asset id (ROOT, the zero id, first); a balance of 0 is not stored.
        let balances: Vec<(&AssetId, &Amount)> = account
            .balances()
            .filter(|(_, balance)| **balance != Amount::ZERO)
            .collect();
        writer.u32_le(count(balances.len())?);
        for (asset, balance) in balances {
            writer.bytes(asset.as_bytes());
            put_amount(&mut writer, *balance);
        }
        put_auth(&mut writer, account.auth())?;
        put_name(&mut writer, account.name());
        put_vote(&mut writer, account)?;
        writer.u8(u8::from(account.ever_validator()));
    }
    Ok(writer.into_vec())
}

fn put_validator(writer: &mut Writer, record: &ValidatorRecord) {
    writer.bytes(record.account.as_bytes());
    put_name(writer, Some(&record.name));
    writer.bytes(&record.keys.consensus.key_id().0);
    writer.u32_le(record.keys.consensus.since);
    writer.bytes(&record.keys.node.key_id().0);
    writer.u32_le(record.keys.node.since);
    match &record.keys.pending_consensus {
        Some((key, at_round)) => {
            writer.u8(1);
            writer.bytes(&key.key_id().0);
            writer.u32_le(key.since);
            writer.u32_le(*at_round);
        }
        None => writer.u8(0),
    }
    writer.u8(record.status.code());
    writer.u32_le(record.resigned);
    match &record.terms {
        Some(terms) => {
            writer.u8(1);
            writer.u16_le(terms.share_bp);
            writer.u8(terms.interval_days);
            writer.bytes(terms.payout.as_bytes());
            writer.u32_le(terms.changed_at);
        }
        None => writer.u8(0),
    }
    writer.u32_le(record.registered);
    let production = &record.production;
    writer.u32_le(production.produced);
    put_amount(writer, production.forged_fees);
    put_amount(writer, production.burned_fees);
    put_amount(writer, production.forged_rewards);
    put_amount(writer, production.donations);
    match &production.last_block {
        Some(id) => {
            writer.u8(1);
            writer.bytes(id);
        }
        None => writer.u8(0),
    }
}

fn validators_payload(validators: &ValidatorSet) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(validators.len())?);
    for record in validators.iter() {
        put_validator(&mut writer, record);
    }
    Ok(writer.into_vec())
}

fn key_index_payload(index: &KeyIndex) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    let entries: Vec<_> = index.iter().filter(|(_, set)| !set.is_empty()).collect();
    writer.u32_le(count(entries.len())?);
    for (key, memberships) in entries {
        writer.bytes(&key.0);
        writer.u32_le(count(memberships.len())?);
        // Ascending by role code and then holder: the order of `Membership`.
        for membership in memberships {
            writer.u8(membership.role.code());
            writer.bytes(membership.holder.as_bytes());
        }
    }
    Ok(writer.into_vec())
}

fn names_payload(names: &NameRegistry) -> Result<Vec<u8>, StateError> {
    let mut writer = Writer::new();
    writer.u32_le(count(names.len())?);
    for (name, record) in names.iter() {
        put_name(&mut writer, Some(name));
        writer.bytes(record.holder.as_bytes());
        writer.u32_le(record.registered_at);
        writer.u32_le(record.transfer_count);
        writer.u32_le(record.last_claim_at);
    }
    Ok(writer.into_vec())
}

/// `TH("heartwood/csd2/section/v1", u8 len(name) ‖ name ‖ payload)`.
pub fn section_hash(name: &str, payload: &[u8]) -> [u8; 32] {
    let length = [u8::try_from(name.len()).unwrap_or(u8::MAX)];
    tagged_hash(
        DomainTag::StateDigestSection,
        &[length.as_slice(), name.as_bytes(), payload],
    )
}

/// `TH("heartwood/csd2/height/v1", u32 height ‖ the eight section hashes)`.
pub fn height_digest(height: u32, section_hashes: &[[u8; 32]; 8]) -> [u8; 32] {
    height_digest_of(height, section_hashes)
}

/// The height digest over any number of section hashes in order: the eight, and the finality
/// section's after them from the lift.
pub fn height_digest_of(height: u32, section_hashes: &[[u8; 32]]) -> [u8; 32] {
    let height = height.to_le_bytes();
    let mut parts: Vec<&[u8]> = vec![height.as_slice()];
    parts.extend(section_hashes.iter().map(|hash| hash.as_slice()));
    tagged_hash(DomainTag::StateDigestHeight, &parts)
}

/// `TH("heartwood/csd2/chain/v1", previous ‖ height_digest)`; the first `previous` is 32 zero bytes.
pub fn chain_digest(previous: &[u8; 32], height_digest: &[u8; 32]) -> [u8; 32] {
    tagged_hash(DomainTag::StateDigestChain, &[previous, height_digest])
}

/// The payload of the finality section of `state`: `Some` at a height at or above the lift.
pub fn finality_payload(state: &State) -> Option<[u8; 32]> {
    (state.tally())
        .filter(|_| state.height() > crate::tally_glue::ANCHOR)
        .map(|tally| tally.section_payload())
}

/// The payload of the finality-rules section of `state`: `Some` at a height at or above the lift of
/// a chain that enforces finality.
pub fn rules_payload(state: &State) -> Option<[u8; 32]> {
    (state.rules())
        .filter(|_| state.height() > crate::tally_glue::ANCHOR)
        .map(|rules| rules.record().payload())
}

/// The height digest over every section present at the height, in the one order of `state.md` and
/// `assets.md` section 14: the eight, then `finality`, `finality-rules`, `assets` and `escrow`, each
/// by the hash of its section and each only when present (the finality sections are the sections'
/// own hashes, as [`Csd2`] holds them).
pub fn height_digest_all(
    height: u32,
    section_hashes: &[[u8; 32]; 8],
    later: [Option<&[u8; 32]>; 4],
) -> [u8; 32] {
    let mut all = section_hashes.to_vec();
    all.extend(later.into_iter().flatten().copied());
    height_digest_of(height, &all)
}

/// The digest of `state` at its height.
pub fn csd2(state: &State) -> Result<Csd2, StateError> {
    // The five sections a ledger determines are built once: the three of the eight, then `assets` and
    // `escrow`, from the same value, each hashed once.
    let sections = ledger_sections(state.ledger())?;
    let [supply_hash, accounts_hash, key_index_hash, assets, escrow] = sections.hashes();
    let payloads = eight_payloads(state, sections)?;
    let mut section_hashes = [[0u8; 32]; 8];
    for ((hash, name), payload) in section_hashes.iter_mut().zip(SECTION_NAMES).zip(&payloads) {
        *hash = match name {
            "supply" => supply_hash,
            "accounts" => accounts_hash,
            "key_index" => key_index_hash,
            _ => None,
        }
        .unwrap_or_else(|| section_hash(name, payload));
    }
    let payload = finality_payload(state);
    let rules = rules_payload(state);
    if payload.is_none() && rules.is_some() {
        return Err(StateError::Invariant(
            "a chain that enforces finality keeps no tally",
        ));
    }
    let finality = payload.map(|payload| section_hash(FINALITY_SECTION, &payload));
    let finality_rules = rules.map(|rules| section_hash(FINALITY_RULES_SECTION, &rules));
    let height_digest = height_digest_all(
        state.height(),
        &section_hashes,
        [
            finality.as_ref(),
            finality_rules.as_ref(),
            assets.as_ref(),
            escrow.as_ref(),
        ],
    );
    Ok(Csd2 {
        height: state.height(),
        section_hashes,
        finality,
        finality_rules,
        assets,
        escrow,
        height_digest,
    })
}

/// The running digest over the heights of a replay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainDigest {
    current: [u8; 32],
}

impl ChainDigest {
    /// A running digest before height 1: 32 zero bytes.
    pub fn new() -> ChainDigest {
        ChainDigest::default()
    }

    /// The running digest so far.
    pub fn current(&self) -> &[u8; 32] {
        &self.current
    }

    /// Fold the digest of `state` (the next height) in and return the new running digest.
    pub fn update(&mut self, state: &State) -> Result<[u8; 32], StateError> {
        let digest = csd2(state)?;
        self.current = chain_digest(&self.current, &digest.height_digest);
        Ok(self.current)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use heartwood_primitives::hex;

    use super::*;
    use crate::testkit::address;

    /// The worked example of the specification (`csd2_one_seat`): a state just after its genesis
    /// block.
    const BLOCKS_PAYLOAD: &str =
        "01000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e00000000";
    const BLOCKS_HASH: &str = "2a7b2dffb7893d5d9b7ef3a0a3bc822b1c3bdb96b1c8a1ebaef759705f879627";
    const SECTION_HASHES: [&str; 8] = [
        "2a7b2dffb7893d5d9b7ef3a0a3bc822b1c3bdb96b1c8a1ebaef759705f879627",
        "5b67ea1155486b004548cbe2650aba7f4498a7588e8d580876b5dd02dc7895ed",
        "5942bd95c17326797f09f8ebf70d38a06907596a12d9a0caf3ec2d3c43ca118f",
        "085433ab7e3c49c1fca7b272e1b6c532ae54ff876ffbe572ff61cad6ba3a010f",
        "801bf1c1c54fbe2e9c7e3521727b148f75f06dcf6f845d263439f05c558a123e",
        "71a15b7d3a9cdbc1f45075b507787aab403b5db6456327ab87883e4143832b11",
        "0b2ac02b2f4985160de04850316d30ffc587d177d35bdbe23295e3c9cd3996ce",
        "605115bba5bbd91232f53ce7a8635d16d81a28cb51068d3b54863d222f2fa3a0",
    ];
    const HEIGHT_DIGEST_1: &str =
        "92dc72f8592a7363ed87338a81d48a6f37197e47c22ed15287ea2755d490af0a";
    const CHAIN_DIGEST_1: &str = "5221d14924f26566e12ba8ae232b4effcc2ab197a29e6bbb4777c8d40f3be1fc";

    fn bytes32(text: &str) -> [u8; 32] {
        hex::decode_array::<32>(text).expect("hex")
    }

    #[test]
    fn the_three_hashes_follow_the_specification_example() {
        let payload = hex::decode(BLOCKS_PAYLOAD).expect("hex");
        assert_eq!(hex::encode(&section_hash("blocks", &payload)), BLOCKS_HASH);
        let hashes = SECTION_HASHES.map(bytes32);
        let height = height_digest(1, &hashes);
        assert_eq!(hex::encode(&height), HEIGHT_DIGEST_1);
        assert_eq!(
            hex::encode(&chain_digest(&[0; 32], &height)),
            CHAIN_DIGEST_1
        );
    }

    // ---- the specification's example, the sections that hold no key ------------------------------

    /// The `name = value` lines of the example block `csd2_one_seat` of `state.md`.
    fn example(name: &str) -> String {
        const SPEC: &str = include_str!("../../../docs/spec/state.md");
        let block = SPEC
            .split("```example csd2_one_seat")
            .nth(1)
            .and_then(|rest| rest.split("```").next())
            .expect("the example block");
        block
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} = ")))
            .unwrap_or_else(|| panic!("{name} is in the example"))
            .to_string()
    }

    /// A network of one seat just after its genesis block, as the example describes it, with no
    /// account, validator or key (their sections hold key ids that the example chose freely and no
    /// key has).
    fn one_seat_without_keys() -> State {
        use crate::machine::State;
        use crate::names::NameRecord;
        use crate::round_state::RoundState;
        use crate::supply::{RootCounters, SupplyCounters, SupplyLedger};
        use crate::testkit::{address, name, tip};

        let validator = address(0x61);
        let supply = Amount::new(100_000_000 * 1_000_000_000_000_000_000);
        let mut ledger = crate::ledger::Ledger::new();
        {
            let parts = ledger.parts_mut();
            *parts.supply = SupplyLedger::from_counters([(
                AssetId::ROOT,
                SupplyCounters {
                    issued: supply,
                    burned: Amount::ZERO,
                    migrated_out: Amount::ZERO,
                    hosted: supply,
                    root: Some(RootCounters::default()),
                },
            )])
            .expect("counters");
            parts.names.set(
                name("validatoraa"),
                Some(NameRecord {
                    holder: validator,
                    registered_at: 1,
                    transfer_count: 0,
                    last_claim_at: 0,
                }),
            );
        }
        let genesis_hash = hex::decode_array::<32>(
            "bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e",
        )
        .expect("hex");
        let mut tip = tip(1, 0, 0);
        tip.id = heartwood_crypto::blocks::BlockId::from_bytes(genesis_hash);
        State::from_parts(
            ledger,
            RoundState::from_parts(1, vec![validator], vec![validator], Default::default()),
            Vec::new(),
            tip,
            None,
        )
    }

    #[test]
    fn the_sections_that_hold_no_key_are_those_of_the_specification_example() {
        let payloads = section_payloads(&one_seat_without_keys()).expect("payloads");
        for (index, name) in [
            (0, "blocks"),
            (1, "supply"),
            (2, "rounds"),
            (3, "missed"),
            (7, "names"),
        ] {
            let payload = hex::encode(&payloads[index]);
            assert_eq!(
                payload,
                example(&format!("section_{name}_payload")),
                "{name}"
            );
            assert_eq!(
                hex::encode(&section_hash(name, &payloads[index])),
                example(&format!("section_{name}_hash")),
                "{name}"
            );
            assert_eq!(
                payloads[index].len().to_string(),
                example(&format!("section_{name}_length"))
            );
        }
    }

    #[test]
    fn the_running_digest_folds_the_heights_in_order() {
        let state = one_seat_without_keys();
        let mut running = ChainDigest::new();
        assert_eq!(running.current(), &[0u8; 32]);
        let first = running.update(&state).expect("update");
        let height = csd2(&state).expect("digest").height_digest;
        assert_eq!(first, chain_digest(&[0; 32], &height));
        let second = running.update(&state).expect("update");
        assert_eq!(second, chain_digest(&first, &height));
        assert_ne!(first, second);
    }

    #[test]
    fn a_zero_production_count_is_not_in_the_digest() {
        use crate::round_state::RoundState;
        let plain =
            RoundState::from_parts(3, vec![address(1)], vec![address(1)], Default::default());
        let zero = RoundState::from_parts(
            3,
            vec![address(1)],
            vec![address(1)],
            [(address(1), 0)].into(),
        );
        assert_eq!(rounds_payload(&plain), rounds_payload(&zero));
        let one = RoundState::from_parts(
            3,
            vec![address(1)],
            vec![address(1)],
            [(address(1), 1)].into(),
        );
        assert_ne!(rounds_payload(&plain), rounds_payload(&one));
    }

    #[test]
    fn the_section_names_are_the_eight_of_the_digest() {
        assert_eq!(SECTION_NAMES.len(), 8);
        assert_eq!(SECTION_NAMES.first(), Some(&"blocks"));
        assert_eq!(SECTION_NAMES.last(), Some(&"names"));
    }

    /// The digest as it was before the ledger sections were built once: the ledger's five sections
    /// built twice (once for the eight sections, once for `assets` and `escrow`) and the three of
    /// them hashed twice. The oracle of the test below: [`csd2`] must return what this returns,
    /// for every state.
    fn csd2_built_twice(state: &State) -> Result<Csd2, StateError> {
        let payloads = eight_payloads(state, ledger_sections(state.ledger())?)?;
        let mut section_hashes = [[0u8; 32]; 8];
        for ((hash, name), payload) in section_hashes.iter_mut().zip(SECTION_NAMES).zip(&payloads) {
            *hash = section_hash(name, payload);
        }
        let payload = finality_payload(state);
        let rules = rules_payload(state);
        if payload.is_none() && rules.is_some() {
            return Err(StateError::Invariant(
                "a chain that enforces finality keeps no tally",
            ));
        }
        let finality = payload.map(|payload| section_hash(FINALITY_SECTION, &payload));
        let finality_rules = rules.map(|rules| section_hash(FINALITY_RULES_SECTION, &rules));
        let [_, _, _, assets, escrow] = ledger_sections(state.ledger())?.hashes();
        let height_digest = height_digest_all(
            state.height(),
            &section_hashes,
            [
                finality.as_ref(),
                finality_rules.as_ref(),
                assets.as_ref(),
                escrow.as_ref(),
            ],
        );
        Ok(Csd2 {
            height: state.height(),
            section_hashes,
            finality,
            finality_rules,
            assets,
            escrow,
            height_digest,
        })
    }

    /// A native asset of 1,000 units, all with `creator`.
    fn create_asset(ledger: &mut crate::ledger::Ledger, byte: u8, creator: Address) {
        use crate::assets::record::AssetRecord;
        use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals};
        let id = AssetId::from_bytes([byte; 32]);
        let record = AssetRecord::native(
            id,
            AssetName::parse(format!("Asset {byte}").as_bytes()).expect("a name"),
            AssetSymbol::parse(format!("A{byte}").as_bytes()).expect("a symbol"),
            Decimals::new(2).expect("decimals"),
            creator,
        );
        ledger.register_native(record).expect("register");
        ledger
            .record_issued(id, Amount::new(1_000))
            .expect("issued");
        ledger
            .credit_asset(creator, id, Amount::new(1_000))
            .expect("credit");
    }

    #[test]
    fn the_digest_built_once_equals_the_digest_built_twice() {
        use crate::escrow::{EscrowEntry, EscrowKind};
        use crate::testkit::{Rng, random_parts};
        use heartwood_crypto::assets::EscrowId;
        let mut states = vec![one_seat_without_keys()];
        for seed in 1..=60_u64 {
            let mut rng = Rng::new(seed);
            let mut parts = random_parts(&mut rng, usize::try_from(seed % 14).unwrap_or(0));
            match seed % 3 {
                0 => {}
                1 => {
                    // The asset layer with a few assets.
                    parts.ledger.activate_assets(2).expect("the layer");
                    for byte in 1..=3_u8 {
                        create_asset(&mut parts.ledger, byte, address(byte));
                    }
                }
                _ => {
                    // The asset layer and the escrow with open entries.
                    parts.ledger.activate_assets(2).expect("the layer");
                    parts.ledger.activate_escrow(2).expect("the escrow");
                    for byte in 1..=3_u8 {
                        create_asset(&mut parts.ledger, byte, address(byte));
                        parts
                            .ledger
                            .open_escrow_entry(
                                EscrowId::from_bytes([byte; 32]),
                                EscrowEntry {
                                    kind: EscrowKind::TimeLock { unlock_slot: 90 },
                                    asset: AssetId::from_bytes([byte; 32]),
                                    amount: 5,
                                    sender: address(byte),
                                    recipient: address(byte.wrapping_add(1)),
                                },
                            )
                            .expect("open");
                    }
                }
            }
            states.push(parts.into_state());
        }
        for (at, state) in states.iter().enumerate() {
            let new = csd2(state).expect("built once");
            let old = csd2_built_twice(state).expect("built twice");
            assert_eq!(new, old, "state {at}");
            assert_eq!(
                section_payloads(state).expect("payloads"),
                eight_payloads(state, ledger_sections(state.ledger()).expect("sections"))
                    .expect("payloads"),
                "state {at}"
            );
        }
        // The pieces of a digest that are not the ledger's: the examples of the specification.
        assert!(
            states
                .iter()
                .any(|s| csd2(s).is_ok_and(|d| d.assets.is_some()))
        );
        assert!(
            states
                .iter()
                .any(|s| csd2(s).is_ok_and(|d| d.escrow.is_some()))
        );
    }
}
