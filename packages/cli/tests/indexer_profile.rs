//! The indexer profile of the shipped `app.json` keeps the follower's retry and does not churn its
//! relay.
//!
//! The indexer follows one relay and asks it once at boot (`skipDiscovery`). A relay answers every
//! peer request as "not ready" until its own boot has ended, so an indexer started a few seconds
//! before its relay is refused at boot, and the only thing that brings it back is the follower's
//! own retry: it accepts the seeds again while the node holds fewer peers than
//! `minimumNetworkReach`. `ignoreMinimumNetworkReach` makes the minimum count as reached with no
//! peer at all, which switches that retry off; and a minimum above the number of seeds makes the
//! retry forget the one relay it holds and accept it again every second. So the profile sets no
//! `ignoreMinimumNetworkReach` and a minimum equal to the number of seeds an indexer has.
//!
//! The premises are read from the node's own source, so that a change of the node that makes them
//! false fails here and not at a launch.

use serde_json::Value;

const MONITOR: &str = include_str!("../../p2p/src/monitor.rs");
const SERVER_PLUGINS: &str = include_str!("../../p2p/src/server/plugins/mod.rs");
const ACTIONS: &str = include_str!("../../blockchain/src/follower/actions.rs");
const UPKEEP: &str = include_str!("../../blockchain/src/follower/upkeep.rs");
const CORE_OPTIONS: &str = include_str!("../../core/src/options.rs");
const P2P_OPTIONS: &str = include_str!("../../p2p/src/options.rs");
const INDEXER_APP: &str = include_str!("../../core/src/app/indexer.rs");
const TEMPLATE: &str = include_str!("../src/templates/app.json");

/// The text of `source` from the first `start` to the next `end` (or the end of the file).
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("the node's source no longer holds `{start}`"));
    let rest = &source[from..];
    let to = rest[start.len()..]
        .find(end)
        .map_or(rest.len(), |at| at + start.len());
    &rest[..to]
}

/// Whitespace folded to single spaces, so a premise does not depend on how the source is wrapped.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn the_premises_of_the_profile_are_what_the_nodes_source_says() {
    // 1. A relay answers every peer request as not ready until its own boot has ended.
    let server = flat(SERVER_PLUGINS);
    assert!(
        server.contains("if !parts.node.is_booted() { return Err(ServerRefusal::not_ready())"),
        "the relay no longer refuses peers until it has booted"
    );
    // 2. With `skipDiscovery` the boot accepts the seeds once and starts no status loop after it.
    let boot = flat(between(
        MONITOR,
        "pub async fn boot(",
        "pub async fn update_network_status",
    ));
    assert!(
        boot.contains("self.populate_seed_peers().await?; if self.p.options.skip_discovery {"),
        "the boot no longer accepts the seeds once and then branches on skipDiscovery"
    );
    let after_skip = boot.split("} else {").nth(1).unwrap_or_default();
    assert!(
        after_skip.contains("self.update_network_status(true).await;"),
        "the status loop is no longer started only when discovery is not skipped"
    );
    // 3. The follower accepts the seeds again, from its idle state's upkeep task and when it is
    //    not synced, only while the node holds fewer peers than the minimum reach.
    let actions = flat(ACTIONS);
    let retry =
        "if !self.p.network.has_minimum_peers() { self.p.network.refresh(Refresh::Reseed).await; }";
    assert_eq!(
        actions.matches(retry).count(),
        1,
        "the follower's retry when it is not synced changed"
    );
    assert!(
        actions.contains(
            "let _upkeep = Upkeep::start(Arc::clone(&self.p.network), timing, self.gate.clone());"
        ),
        "the idle follower no longer starts its upkeep task"
    );
    // A discovery always runs; a re-seed only below the minimum, asked again once the gate that
    // keeps the polls from reading an emptied table is held.
    let upkeep = flat(UPKEEP);
    assert!(
        upkeep.contains(
            "if what == Refresh::Discover { network.refresh(what).await; } \
             else if !network.has_minimum_peers() {"
        ) && upkeep.contains("if !network.has_minimum_peers() { network.refresh(what).await; }"),
        "the idle follower's retry changed"
    );
    // 4. `ignoreMinimumNetworkReach` makes the minimum count as reached with no peer; otherwise the
    //    node must hold `minimumNetworkReach` peers.
    let minimum = flat(between(
        MONITOR,
        "pub fn has_minimum_peers",
        "async fn accept_missing_seeds",
    ));
    assert!(
        minimum.contains("if self.p.options.ignore_minimum_network_reach {"),
        "ignoreMinimumNetworkReach no longer decides the minimum"
    );
    assert!(
        minimum.contains(
            "return true; } self.p.repository.len() >= self.p.options.minimum_network_reach"
        ),
        "the minimum is no longer a count of held peers"
    );
    // 5. Every seed acceptance of a reseed first forgets the peer already held at that address, so
    //    a minimum above the number of seeds makes the node drop and accept its relay again.
    let seeds = flat(between(
        MONITOR,
        "pub async fn populate_seed_peers",
        "async fn ",
    ));
    assert!(
        seeds.contains("self.p.repository.forget(ip);"),
        "a reseed no longer forgets the peer it accepts again"
    );
    // 6. The options are the ones the p2p reader takes from `app.json`, and the environment
    //    variable the node maps for the minimum is the same option.
    assert!(P2P_OPTIONS.contains("int(\"minimumNetworkReach\", 0)"));
    assert!(P2P_OPTIONS.contains("flag(\"ignoreMinimumNetworkReach\")"));
    assert!(P2P_OPTIONS.contains("flag(\"skipDiscovery\")"));
    assert!(
        CORE_OPTIONS.contains("(\"HEARTWOOD_P2P_MIN_NETWORK_REACH\", \"minimumNetworkReach\")")
    );
}

/// How many seeds an indexer has: the node refuses an indexer whose `peers.json` does not list
/// exactly one relay.
fn seeds_of_an_indexer() -> usize {
    let rule = flat(between(
        INDEXER_APP,
        "pub fn check_one_relay",
        "/// The address",
    ));
    assert!(
        rule.contains("[only] if only.node_id.is_some() && peers.sources.is_empty() => Ok(())"),
        "the indexer's one-relay rule changed"
    );
    assert!(
        rule.contains("(give exactly one)"),
        "the indexer's one-relay rule changed"
    );
    1
}

#[test]
fn the_indexer_profile_keeps_the_followers_retry_and_does_not_churn_its_relay() {
    let template: Value = serde_json::from_str(TEMPLATE).expect("the template is JSON");
    let plugins = template["indexer"]["plugins"].as_array().expect("plugins");
    let p2p = plugins
        .iter()
        .find(|plugin| plugin["package"] == "heartwood-p2p")
        .expect("the indexer profile has the peer plugin");
    let options = &p2p["options"];
    // The boot asks the seed once, so the retry must stay on: no `ignoreMinimumNetworkReach`.
    assert!(
        options
            .get("ignoreMinimumNetworkReach")
            .is_none_or(|value| value == false),
        "the profile switches the follower's retry off with ignoreMinimumNetworkReach"
    );
    assert_eq!(options["skipDiscovery"], true);
    // And the minimum is the number of seeds: more would drop and accept the relay every second.
    let seeds = seeds_of_an_indexer();
    assert_eq!(
        options["minimumNetworkReach"], seeds,
        "the minimum network reach must equal the number of seeds ({seeds})"
    );
}
