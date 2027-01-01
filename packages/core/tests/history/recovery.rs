//! Replay §14.2 over sealed history with the signed four-seat processor fixture.
//! The network file is pinned locally. Entries live beyond the tip to ensure
//! that the recovery round, not the nominal entry height, triggers a decision.

#[path = "../../../blockchain/tests/lifted/mod.rs"]
pub(super) mod lifted;

use heartwood_crypto::Milestones;
use heartwood_primitives::{Address, hex};
use lifted::{Lifted, milestones_enforced_released_with, net_enforced, producer_in};

use crate::common::Net;
type Hash = [u8; 32];
const CADENCE: u32 = 3;
const SLOT: u32 = 37; // Missed rounds 8 and 9 and the first slot of round 10.
pub(super) fn settings(entries: &str) -> Milestones {
    milestones_enforced_released_with(
        CADENCE,
        r#""finality.jailElectionChecks":68,"finality.inactivityRounds":24,"#,
        entries,
    )
}

pub(super) fn record(round: u32, set: u32, anchor: u32, id: Hash, members: &[Address]) -> String {
    let mut validators: Vec<_> = members.iter().map(|a| hex::encode(a.as_bytes())).collect();
    validators.sort();
    let entry = serde_json::json!({
        "height": 1_000 + round,
        "finality.recovery": {
            "round": round,
            "setId": set,
            "anchor": {"height": anchor, "blockId": hex::encode(&id)},
            "validators": validators
        }
    });
    format!(",{entry}")
}

/// Elect and seat one new member, elect another, then rotate the seated
/// consensus keys at the end of round 7. Without recovery the second pending
/// pair would take effect at the next opener.
fn before_recovery(net: &Net) -> Lifted<'_> {
    let mut chain = Lifted::new(net);
    for slot in 1..=27 {
        let txs = match slot {
            1 => vec![chain.register(0, "firstseat")],
            2 => vec![chain.vote(1, "firstseat")],
            18 => vec![chain.register(2, "secondseat")],
            19 => vec![chain.vote(3, "secondseat")],
            27 => {
                let members = chain.state.round().seated().to_vec();
                members
                    .iter()
                    .map(|account| chain.rotate(account))
                    .collect()
            }
            _ => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    assert_eq!(chain.state.set_sequence(), 1);
    let pending = chain.state.rules().unwrap().set_change().pending.unwrap();
    assert_eq!(pending.entering, net.others[2].address);
    assert!(pending.election_height <= chain.state.finalized_height().unwrap());
    assert_eq!(chain.round_and_sequence(SLOT).1, 2);
    chain
}

/// Include a removable witness on the recovery opener and on the full tail.
/// Keep the same release text across cold starts, independent of the stores.
pub(super) fn stopped_fixture() -> (Net, String, Vec<Vec<u8>>) {
    let mut net = net_enforced(CADENCE).released(settings(""));
    let chain = before_recovery(&net);
    let members = chain.state.round().seated().to_vec();
    let anchor = chain.state.finalized_height().unwrap();
    let id = producer_in(&net, &chain.blocks, anchor).unwrap().id;
    let entries = record(8, 1, 1, [0; 32], &members) + &record(10, 3, anchor, id, &members);
    let held = chain.into_held();
    net.milestones = settings(&entries);
    let mut chain = Lifted::from_held(&net, held);
    for slot in SLOT..=52 {
        chain.accept(slot, &[chain.transfer(4, 5, 100)]);
    }
    let blocks = chain.blocks;
    (net, entries, blocks)
}
