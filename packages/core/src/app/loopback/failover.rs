//! A forger linked to one relay whose relay goes down, and the relay it arrives at next, on
//! loopback: two relays of one chain, one forger naming both (the first, then the fallback), the
//! first relay stopped, and the time until the forger is answered by the fallback. No devnet, no
//! long run, plain well-formed inputs only.
//!
//! The forger holds the consensus key of the first seat. The first relay hosts that seat. The
//! fallback either hosts nothing (it lists no validators) or hosts the other seat, as the
//! persistent devnet's failover layout does when the fallback is another validator's relay.
//! What each fallback does is measured and printed (`--nocapture`).

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_cli::config_forger::{self, ValidatorFlags};
use heartwood_crypto::genesis::devnet::address_of_seed;
use heartwood_forger::options::{Options, RelayHost};
use heartwood_p2p::attestation::node_round;
use heartwood_p2p::identity as node_key;
use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::server::forger_link::{Admission, Refusal};
use heartwood_p2p::view::ChainView;
use heartwood_primitives::Hrp;
use tokio::time::Instant;

use super::{
    Shape, Tree, core_profile, free_port, genesis_shaped, hex, iso, now_seconds, serving_at,
};
use crate::app::forger::Attached;
use crate::app::relay::Serving;
use crate::app::testing::Genesis;
use crate::unlock::Unlocker;

/// What the fallback relay is configured to host.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fallback {
    /// No `validators.json`: the relay admits the keys of the validators the chain seats.
    HostsNothing,
    /// The other seat's validator, as another validator's relay in the devnet's failover layout.
    HostsAnother,
}

/// A tree over `genesis` for a relay that hosts the validator seated at `seat` of the round order
/// (its consensus key in `validators.json`, its node key the node key), or, with `hosts` false,
/// a relay that lists no validators and has a node key of its own.
fn seat_tree(name: &str, genesis: Genesis, seat: usize, hosts: bool) -> Tree {
    let tree = Tree::of(name, genesis);
    if !hosts {
        heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
        return tree;
    }
    let who = tree.genesis.state.round().order()[seat];
    let seeds = &tree.genesis.seeds.validators;
    let held = seeds
        .iter()
        .find(|validator| address_of_seed(&validator.account) == who)
        .expect("the seated validator is one of the fixture's");
    let flags = ValidatorFlags {
        address: Some(who.to_text(Hrp::Tice)),
        consensus_seed: Some(hex(&held.consensus)),
        ..ValidatorFlags::default()
    };
    config_forger::write(&tree.config(), &[flags], false).unwrap();
    node_key::write_seed(&tree.config(), &held.node).unwrap();
    tree
}

/// The measures of one run.
struct Run {
    /// The time from the stop of the first relay until the fallback answered the forger, when it
    /// did within the window.
    answered_after: Option<Duration>,
    /// The text of the last failure the forger met in the window.
    last_failure: String,
    /// The number of failed calls in the window.
    failures: u32,
    /// Whether any forger link is attached at the fallback when the window ends.
    linked: bool,
    /// What the fallback's admission, built from the `validators.json` the fallback read (none
    /// when it has none), says of the forger's own consensus key: `None` when it admits the key.
    admission_of_forger_key: Option<Refusal>,
    /// The time from the restart of the first relay until the forger is answered by it again.
    back_after: Option<Duration>,
}

/// One run: the forger linked to the first relay, the first relay stopped, `window` of calls, then
/// the first relay started again.
async fn run(fallback: Fallback, ips: (u8, u8), window: Duration) -> Run {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let hosts = fallback == Fallback::HostsAnother;
    let tag = if hosts { "another" } else { "nothing" };
    let tree_a = seat_tree(
        &format!("fo-a-{tag}"),
        genesis_shaped(2, &epoch, &shape),
        0,
        true,
    );
    let tree_b = seat_tree(
        &format!("fo-b-{tag}"),
        genesis_shaped(2, &epoch, &shape),
        1,
        hosts,
    );
    let (a_ip, b_ip) = (
        Ipv4Addr::new(127, 0, 0, ips.0),
        Ipv4Addr::new(127, 0, 0, ips.1),
    );
    let (a_port, b_port) = (free_port(a_ip), free_port(b_ip));
    let config_a = core_profile(&tree_a);
    let (a, _) = serving_at(&config_a, a_ip, a_port).await;
    tree_b.peers(&[serde_json::json!({
        "ip": a_ip.to_string(), "port": a_port, "nodeId": a.relay.transport.node_id.to_hex(),
    })]);
    let (b, _) = serving_at(&tree_b.load(), b_ip, b_port).await;

    let host = |ip: Ipv4Addr, port: u16, relay: &Serving| {
        RelayHost::new(&ip.to_string(), port, relay.relay.transport.node_id).unwrap()
    };
    let (host_a, host_b) = (host(a_ip, a_port, &a), host(b_ip, b_port, &b));
    let options = Options {
        relays: vec![host_a.clone(), host_b.clone()],
        delay: Duration::ZERO,
        local_address: None,
    };
    let forger_config = config_a.forger().expect("the profile lists a forger");
    let forger = Attached::start(&forger_config, options, &Unlocker::new(None))
        .await
        .expect("a forger that starts");
    let client = forger.client().clone();

    // Linked to the first relay: it answers, and it is the relay selected.
    let linked = |relay: &RelayHost| {
        let client = client.clone();
        let relay = relay.clone();
        async move {
            use heartwood_forger::seams::RelayLink;
            client.get_round().await.is_ok() && client.selected() == relay
        }
    };
    let limit = Instant::now() + Duration::from_secs(60);
    while !linked(&host_a).await {
        assert!(
            Instant::now() < limit,
            "the forger never linked to the first relay"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The first relay is gone.
    a.stop(Ok(())).await.expect("a clean stop");
    let stopped = Instant::now();
    let mut answered_after = None;
    let mut last_failure = String::new();
    let mut failures = 0;
    while stopped.elapsed() < window {
        use heartwood_forger::seams::RelayLink;
        match client.get_round().await {
            Ok(_) if client.selected() == host_b => {
                answered_after = Some(stopped.elapsed());
                break;
            }
            Ok(_) => {}
            Err(failure) => {
                failures += 1;
                last_failure = failure.to_string();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let linked_at_b = b.relay.attestation.is_attached();
    let admission_of_forger_key = {
        let chain: Arc<dyn ChainView> = b.view.clone();
        let hosted = crate::app::network::hosted_validators(&tree_b.config(), Hrp::Tice)
            .expect("the fallback's validators.json reads");
        let admission = hosted.map_or_else(Admission::new, Admission::hosting);
        let forger_validator = tree_a.genesis.state.round().order()[0];
        let round = u32::try_from(node_round(chain.as_ref())).expect("a small round");
        let key = chain
            .consensus_key_for_round(&forger_validator, round)
            .expect("the first seat has a consensus key");
        admission
            .admit(chain.as_ref(), Vec::new, NodeId::of(&key), true)
            .err()
    };

    // The first relay comes back on its directories and its address.
    let (a, _) = serving_at(&config_a, a_ip, a_port).await;
    let back = Instant::now();
    let mut back_after = None;
    while back.elapsed() < Duration::from_secs(90) {
        if linked(&host_a).await {
            back_after = Some(back.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    forger.stop().await;
    b.stop(Ok(())).await.expect("a clean stop");
    a.stop(Ok(())).await.expect("a clean stop");
    Run {
        answered_after,
        last_failure,
        failures,
        linked: linked_at_b,
        admission_of_forger_key,
        back_after,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_relay_that_hosts_nothing_answers_the_forger_when_its_relay_goes_down() {
    let run = run(Fallback::HostsNothing, (25, 26), Duration::from_secs(40)).await;
    eprintln!(
        "fallback hosts nothing: answered after {:?}, {} failed calls, last failure {:?}, linked at the fallback {}, first relay answers again after {:?}",
        run.answered_after, run.failures, run.last_failure, run.linked, run.back_after
    );
    let gap = run.answered_after.expect("the fallback answered");
    assert_eq!(
        run.admission_of_forger_key, None,
        "the fallback admits the forger's key"
    );
    assert!(
        run.linked,
        "the forger's links are attached at the fallback"
    );
    assert!(gap < Duration::from_secs(40), "{gap:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_relay_that_hosts_another_validator_refuses_the_forger_until_its_relay_is_back()
{
    let run = run(Fallback::HostsAnother, (27, 28), Duration::from_secs(20)).await;
    eprintln!(
        "fallback hosts another validator: answered after {:?}, {} failed calls, last failure {:?}, linked at the fallback {}, first relay answers again after {:?}",
        run.answered_after, run.failures, run.last_failure, run.linked, run.back_after
    );
    assert_eq!(run.answered_after, None, "the fallback never answered");
    assert!(run.failures > 10, "{} failed calls", run.failures);
    assert!(
        run.last_failure.contains("server disconnected"),
        "{}",
        run.last_failure
    );
    assert_eq!(
        run.admission_of_forger_key,
        Some(Refusal::UnknownKey),
        "the fallback's admission refuses the forger's valid key as unknown, for it hosts another validator"
    );
    assert!(!run.linked, "no forger link is attached at the fallback");
    assert!(run.back_after.is_some(), "the first relay answers again");
}
