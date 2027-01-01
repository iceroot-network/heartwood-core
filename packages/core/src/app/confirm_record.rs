//! `heartwood forger confirm-record`: the operator's confirmation of a validator's signing record
//! when it falls behind the chain (see `docs/finality.md` section 12).
//!
//! The command reads what the chain shows from the validator's relay: the validator's latest block
//! on the relay's chain, the tip, and the expected previously prevoted height of the relay's
//! finality view (0 where the relay serves none before the finality fields are lifted; from the lift
//! a relay that gives no view is refused, and nothing is written). It prints the values it would write and the
//! risk of writing them ([`heartwood_forger::restart::RISK`]), and writes only with `--yes`. It
//! holds the forger's process lock while it works, so it refuses while a forger of the instance is
//! running, and it asks only the relay of the forger's own options.
//!
//! The command rewrites an existing record: the block the record holds stays, the two bounds are
//! raised, `confirmedAt` is the tip. While that block's slot is still ahead of this host's clock
//! the command says until when the validator signs nothing new. A validator with no record has no
//! block to keep, and the command says so and writes nothing.

use std::sync::Arc;
use std::time::Duration;

use heartwood_cli::Role;
use heartwood_cli::config_forger;
use heartwood_cli::{doneln, outln};
use heartwood_crypto::Milestones;
use heartwood_forger::chain_read::{
    ASK_WITHIN, ChainRead, ReadError, height_ceiling, read_chain_at,
};
use heartwood_forger::client::{Client, ClientOptions, LinkFacts, LinkKey};
use heartwood_forger::first_start::{first_block_tip, fresh_start};
use heartwood_forger::options::Options;
use heartwood_forger::restart::{self, ChainFacts, ConfirmError};
use heartwood_forger::round_entry::entry_of_round;
use heartwood_forger::seams::{Deadline, RelayLink};
use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, ValidatorRecords};
use heartwood_p2p::tls::NodeIdentity;
use heartwood_primitives::{Address, ChainIdentity};
use tokio::runtime::Builder;

use super::forger::{ForgerError, activations, check_keys_in_dir, component, config, held};
use crate::VERSION;
use crate::commands::forger::{ForgerConfirmRecord, ForgerRun, confirmation_text, slot_ahead_text};
use crate::config::ForgerConfig;
use crate::lock::{self, ProcessLock};
use crate::unlock::Unlocker;

fn explain(error: ConfirmError, address: &str, facts: ChainFacts, earlier: bool) -> ForgerError {
    if error == ConfirmError::NothingToConfirm && fresh_start(facts.own_latest, earlier) {
        return component(first_block_tip(address));
    }
    component(error)
}

/// Run the confirmation with the flags `args`, with the process's environment, home directory and
/// working directory.
pub fn run(args: &ForgerConfirmRecord) -> Result<(), ForgerError> {
    let (process, home, cwd) = super::relay::process_context().map_err(ForgerError::Config)?;
    let flags = ForgerRun {
        token: args.token.clone(),
        network: args.network.clone(),
        env: args.env.clone(),
        skip_prompts: false,
        passphrase_file: args.passphrase_file.clone(),
        first_start_without_record: false,
        never_signed: None,
    };
    let forger = ForgerConfig::load(&flags, &process, &home, &cwd).map_err(config)?;
    let base = &forger.base;
    // The command holds the validators' seeds while it dials: the precautions of a forger.
    super::hardening::seed_holder(&base.paths, &base.network).map_err(config)?;
    check_keys_in_dir(
        &base.paths.config,
        &base.network,
        &base.token,
        forger.passphrase_file.as_deref(),
    )?;
    let relays = Options::from_json(&forger.forger).map_err(config)?;
    let hrp = forger.crypto.network.hrp;
    let validator = Address::parse(&args.validator, hrp)
        .map_err(|error| config(format!("--validator {}: {error}", args.validator)))?;
    let instance = lock::instance(Role::Forger, &base.token, &base.network, &base.paths);
    let _lock =
        ProcessLock::acquire(&instance).map_err(|error| ForgerError::Locked(error.to_string()))?;
    // The command dials the relay over the authenticated link, whose handshake checks ML-DSA
    // signatures: the self-test runs first, as at a forger's start, or every check is refused.
    crate::selftest::at_start(Role::Forger.name())
        .map_err(|error| ForgerError::SelfTest(error.to_string()))?;
    super::generation::check_signing(&base.paths.data, &forger.crypto, &base.token)
        .map_err(config)?;
    let chain = ChainIdentity {
        chain_id: forger.crypto.network.chain_id,
        genesis_hash: forger.crypto.network.genesis_hash.ok_or_else(|| {
            config("network.json pins no genesis hash: the network has no genesis")
        })?,
        hrp,
    };
    let mut records = ValidatorRecords::open(&base.paths.data, &chain).map_err(component)?;
    let unlock = Unlocker::new(forger.passphrase_file.clone());
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(component)?;
    let facts = runtime.block_on(read_facts(&forger, relays, &unlock, validator, chain));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let (facts, latest) = facts?;
    let current = records.get(&validator);
    let earlier = records.earlier_layout_present();
    let confirmed = restart::confirm_record(current, facts, args.height, args.prevoted)
        .map_err(|error| explain(error, &args.validator, facts, earlier))?;
    let confirmed = if let Some(latest) = latest {
        let bound = merge_bound(confirmed, latest)?;
        if current.is_some_and(|held| held.last.slot < bound.last.slot) {
            outln!(
                "A newer authenticated header raises the slot bound to {}. This header cannot be resent.",
                bound.last.slot
            );
        }
        bound
    } else {
        confirmed
    };
    outln!(
        "{}",
        confirmation_text(&args.validator, current, facts, &confirmed)
    );
    let milestones = &forger.crypto.milestones;
    let block_time = milestones.at(facts.tip.saturating_add(1)).block_time;
    let now_ms = heartwood_kernel::Clock::now_ms(&heartwood_kernel::SystemClock);
    let epoch_ms = i64::from(forger.crypto.network.epoch_seconds).saturating_mul(1000);
    let ahead = |time| slot_ahead_text(&confirmed, now_ms, epoch_ms, u64::from(time));
    if let Some(ahead) = block_time.and_then(ahead) {
        outln!("\n{ahead}");
    }
    if !args.yes {
        outln!("Nothing was written. Run the command again with --yes to write the record.");
        return Ok(());
    }
    records.record(confirmed).map_err(component)?;
    doneln!("The record was written.");
    Ok(())
}

// Preserve the local bytes on an identical slot. Accept a newer slot
// only as an authenticated non-resend bound and carry all old bounds forward.
fn merge_bound(
    mut local: SigningRecordByValidator,
    latest: SigningRecordByValidator,
) -> Result<SigningRecordByValidator, ForgerError> {
    if local.last.slot == latest.last.slot && local.last.id != latest.last.id {
        return Err(component("conflicting signed headers at one slot"));
    }
    local.max_height_previously_forged = local.height_bound().max(latest.height_bound());
    local.max_height_prevoted = local.max_height_prevoted.max(latest.max_height_prevoted);
    if latest.last.slot > local.last.slot {
        local.last = latest.last;
        local.key_id = latest.key_id;
    }
    local.check().map_err(component)?;
    Ok(local)
}

/// What the chain shows of `validator`, asked of the relay of `options`: the validator's latest
/// block, the tip and the expected previously prevoted height. The relay must report that it is
/// synced: its network state is its own and at the tip of its round.
async fn read_facts(
    forger: &ForgerConfig,
    options: Options,
    unlock: &Unlocker,
    validator: Address,
    chain: ChainIdentity,
) -> Result<(ChainFacts, Option<SigningRecordByValidator>), ForgerError> {
    let base = &forger.base;
    let loaded = config_forger::load(&base.paths.config).map_err(config)?;
    let entry = (loaded.iter().find(|entry| entry.address == validator))
        .ok_or_else(|| config("the key file lists no such validator"))?;
    let mut link_keys = Vec::new();
    let mut public = Vec::new();
    for key in std::iter::once(&entry.enacted).chain(entry.pending.iter()) {
        let key = held(&base.paths.config, key, unlock)?;
        if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
            public.push(key.signer.public_key());
        }
        link_keys.push(LinkKey {
            validator,
            identity: NodeIdentity::new(Arc::clone(&key.seed)),
        });
    }
    let activations = activations(&forger.crypto.milestones);
    let client = Client::new(
        ClientOptions {
            relays: options.relays.clone(),
            local_address: options.local_address,
            version: VERSION.to_owned(),
            facts: LinkFacts::at(&activations, chain, 1),
            activations,
        },
        link_keys,
    )
    .map_err(component)?;
    // The relay's tip and latest block are bound by this host's own clock: a relay that states more
    // than a chain can have by now is not written into the record.
    let epoch_ms = i64::from(forger.crypto.network.epoch_seconds).saturating_mul(1000);
    let ceiling = height_ceiling(
        &forger.crypto.milestones,
        heartwood_kernel::Clock::now_ms(&heartwood_kernel::SystemClock),
        epoch_ms,
    );
    let read = read_for_next_block(&client, &forger.crypto.milestones, &validator, ceiling).await;
    client.dispose();
    let read = read.map_err(|error| match error {
        ReadError::AboveClock(_) => component(format!("{error}; nothing was written")),
        error => component(format!("{error}: run the command again")),
    })?;
    let height = read.facts.own_latest;
    let latest = if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() && height > 0 {
        let scope = heartwood_primitives::SigningScope {
            chain,
            context: heartwood_primitives::SigningContext::Chain,
        };
        let bytes = read
            .block
            .as_deref()
            .ok_or_else(|| component("missing historical header"))?;
        let time = forger
            .crypto
            .milestones
            .at(height)
            .block_time
            .filter(|t| *t > 0)
            .ok_or_else(|| component("missing block time"))?;
        Some(
            heartwood_forger::first_start::authenticated_bound(
                &scope,
                &validator,
                height,
                bytes,
                u64::from(time),
                &public,
            )
            .map_err(component)?,
        )
    } else {
        None
    };
    Ok((read.facts, latest))
}

/// What the chain shows of `validator`, read for the block after the relay's tip: from the lift of
/// the finality fields a relay that gives no finality view is not read (the confirmation would
/// record a prevoted height of 0, and the rule is the current expected one), and before it the
/// read is the one the chain had before the view existed. The lift is the milestone value in force
/// for the next block, read through the forger's own reader of the entry of a round
/// ([`entry_of_round`]); `finality.fieldsFrom` can only sit at height 1 and only be turned on, so
/// the entry at the next block's height is the entry of its round. A chain whose milestones lift
/// the fields nowhere is read with no question asked first. `ceiling` is the most height this
/// host's own clock allows ([`height_ceiling`]; `None` is no bound).
pub async fn read_for_next_block<L: RelayLink>(
    link: &L,
    milestones: &Milestones,
    validator: &Address,
    ceiling: Option<u32>,
) -> Result<ChainRead, ReadError> {
    let lifted = if milestones
        .all()
        .iter()
        .any(|params| params.lifts_finality_fields())
    {
        let tip = link.get_round().await?.last_block.height;
        entry_of_round(milestones, tip.saturating_add(1)).lifts_finality_fields()
    } else {
        false
    };
    let within = |_| Deadline::after(ASK_WITHIN);
    let with_block = heartwood_crypto::managers::config::SEALING_HEIGHT.is_some();
    read_chain_at(link, validator, with_block, lifted, ceiling, within, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_only_suggests_a_first_start_without_a_record_or_block() {
        let facts = ChainFacts {
            own_latest: 0,
            tip: 100,
            expected_mhp: 80,
        };
        let address = Address::from_bytes([1; 32]).to_text(heartwood_primitives::Hrp::Tice);
        let missing = |facts, earlier| {
            let error = restart::confirm_record(None, facts, None, None).unwrap_err();
            explain(error, &address, facts, earlier).to_string()
        };
        let tip = missing(facts, false);
        assert!(tip.contains("no signing record to confirm"));
        assert!(tip.contains(&format!("--never-signed {address}")));
        assert_eq!(tip, first_block_tip(&address));
        let prior = ChainFacts {
            own_latest: 80,
            ..facts
        };
        for advice in [missing(facts, true), missing(prior, false)] {
            assert!(!advice.contains("--never-signed"));
            assert!(advice.contains("recovery procedure"));
        }
        let other = ConfirmError::ViewAboveTip {
            expected_mhp: 101,
            tip: 100,
        };
        assert_eq!(
            explain(other, &address, facts, false).to_string(),
            other.to_string()
        );
    }

    #[test]
    fn a_confirmation_keeps_local_bytes_and_never_lowers_a_bound() {
        let record = |slot, id| SigningRecordByValidator {
            chain_id: 2,
            genesis_hash: [1; 32],
            validator: Address::from_bytes([2; 32]),
            key_id: heartwood_primitives::KeyId([id; 32]),
            last: heartwood_forger::seams::Signed {
                height: 20,
                slot,
                id: heartwood_crypto::blocks::BlockId::from_bytes([id; 32]),
                bytes: vec![id],
            },
            max_height_previously_forged: 40,
            max_height_prevoted: 17,
            confirmed_at: Some(40),
        };
        let local = record(20, 3);
        let mut same = local.clone();
        same.last.bytes = vec![7];
        assert_eq!(merge_bound(local.clone(), same).unwrap(), local);
        assert!(merge_bound(local.clone(), record(20, 4)).is_err());
        let mut older = record(19, 5);
        older.max_height_prevoted = 18;
        let retained = merge_bound(local.clone(), older).unwrap();
        assert_eq!(retained.last, local.last);
        assert_eq!(retained.max_height_prevoted, 18);
        let mut next = record(21, 6);
        next.max_height_previously_forged = 19;
        next.max_height_prevoted = 12;
        let moved = merge_bound(local, next.clone()).unwrap();
        assert_eq!(moved.last, next.last);
        assert_eq!(moved.key_id, next.key_id);
        assert_eq!((moved.height_bound(), moved.max_height_prevoted), (40, 17));
    }
}
