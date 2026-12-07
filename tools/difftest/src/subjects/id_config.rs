//! The configuration operations: the donation list, whole milestone files, the lists of listed
//! versions, the `network.json` reader and the ceremony nonce of the `genesis` commands.

use heartwood_cli::genesis::request::parse_nonce;
use heartwood_crypto::managers::{Hrp, Milestones, Network, Values};
use heartwood_primitives::address::Address;
use heartwood_primitives::hex;
use serde_json::json;

use super::{Case, Outcome, Verdict, array32, failed, number, output, refused, text, version_list};

/// Whether the loader accepts the donation list of the record, as the milestone file writes it:
/// each address as Bech32m text of the test prefix.
pub(super) fn donations_load(case: &Case<'_>) -> Outcome<Verdict> {
    let mut items = Vec::new();
    for item in case.input["donations"]
        .as_array()
        .ok_or_else(|| failed("no donations"))?
    {
        let address = Address::from_bytes(array32(item, "address")?);
        items.push(json!({
            "address": address.to_text(Hrp::Tice),
            "basisPoints": item["basis_points"],
        }));
    }
    let file = json!({"milestones": [{"height": 1, "donations": items}]}).to_string();
    match Milestones::load(&file, Hrp::Tice) {
        Ok(_) => output(json!({ "accepted": true })),
        Err(error) => refused(error.code.as_str()),
    }
}

/// Whether the loader accepts the milestone entries of the record, as the file writes them.
pub(super) fn milestones_load(case: &Case<'_>) -> Outcome<Verdict> {
    let entries = case.input["milestones"]
        .as_array()
        .ok_or_else(|| failed("no milestone entries"))?;
    let file = json!({ "milestones": entries }).to_string();
    match Milestones::load(&file, Hrp::Tice) {
        Ok(_) => output(json!({ "accepted": true })),
        Err(error) => refused(error.code.as_str()),
    }
}

/// Whether the `network.json` reader accepts the object of the record, and the epoch in seconds
/// it reads from it. The text is the object written as it stands: the record holds plain values.
pub(super) fn network_load(case: &Case<'_>) -> Outcome<Verdict> {
    let network = case
        .input
        .get("network")
        .filter(|value| value.is_object())
        .ok_or_else(|| failed("no network object"))?;
    match Network::load(&network.to_string()) {
        Ok(loaded) => output(json!({
            "accepted": true,
            "epoch_seconds": loaded.epoch_seconds,
        })),
        Err(error) => refused(error.code.as_str()),
    }
}

/// The ceremony nonce as the `genesis` commands read it from their flag: the answer is the nonce
/// the command takes, or the code of its refusal.
pub(super) fn genesis_nonce_parse(case: &Case<'_>) -> Outcome<Verdict> {
    match parse_nonce(text(case.input, "nonce")?) {
        Ok(nonce) => output(json!({ "nonce": hex::encode(&nonce) })),
        Err(error) => refused(error.code()),
    }
}

pub(super) fn version_listed(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let listed = version_list(&input["listed"])?;
    let version = u8::try_from(number(input, "version")?).map_err(|_| failed("a version"))?;
    let (accepted, code) = match text(input, "kind")? {
        "header" => {
            let values = Values {
                header_versions: Some(listed),
                ..Values::default()
            };
            (
                values.lists_header_version(version),
                "header_version_unlisted",
            )
        }
        "tx_format" => {
            let values = Values {
                transaction_formats: Some(listed),
                ..Values::default()
            };
            (values.lists_transaction_format(version), "format_unlisted")
        }
        other => return Err(failed(format!("an unknown kind of version list {other}"))),
    };
    if accepted {
        output(json!({ "accepted": true }))
    } else {
        refused(code)
    }
}
