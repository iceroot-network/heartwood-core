//! The layouts that change how nodes reach each other, as edits of a node's files: the sentry layout
//! of S-ID-L16 (a validator's relay kept private behind two sentries) and the address lists that
//! split a devnet into groups for S-ID-L12's partition.
//!
//! A devnet on loopback has no firewall to cut a link, so a partition is made with the relay's own
//! `blacklist` option: every relay refuses the addresses of the nodes outside its group, and the
//! relays restart to drop the links they held. A heal removes the lists and restarts them again.
//! The functions here are pure; the driver reads and writes the files.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::run::Res;

/// The relay of node 5 is the private one; nodes 6 and 7 are its sentries.
pub const PRIVATE_NODE: u32 = 5;
/// The sentries: the relay-only nodes after the five validator nodes.
pub const SENTRY_NODES: [u32; 2] = [6, 7];

/// The relay address of node `k` (`127.P.(10+k)`).
pub fn relay_address(prefix: [u8; 3], k: u32) -> Res<String> {
    let last = u8::try_from(10 + k).map_err(|_| format!("node {k} has no address"))?;
    Ok(format!("{}.{}.{}.{last}", prefix[0], prefix[1], prefix[2]))
}

/// The address of node `k`'s forger in a failover layout (`127.P.(110+k)`).
pub fn forger_address(prefix: [u8; 3], k: u32) -> Res<String> {
    let last = u8::try_from(110 + k).map_err(|_| format!("node {k} has no forger address"))?;
    Ok(format!("{}.{}.{}.{last}", prefix[0], prefix[1], prefix[2]))
}

/// An edit of the options of a relay's `heartwood-p2p` plugin: a key set to a value, or removed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct P2pEdit {
    /// The keys to set.
    pub set: BTreeMap<String, Value>,
    /// The keys to remove.
    pub remove: Vec<String>,
}

/// What each node's files become in the sentry layout: the p2p edit of its relay profile and its
/// peers (the nodes it dials, by number).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEdit {
    /// The edit of the relay's p2p options.
    pub p2p: P2pEdit,
    /// The nodes whose entries stay in `peers.json`.
    pub peers: Vec<u32>,
}

/// The sentry layout over `nodes` (all of the devnet's nodes, 1 to 7): node 5 relays privately
/// through nodes 6 and 7; nobody else lists node 5 as a peer; the sentries hide node 5 in their
/// `getPeers` answers.
pub fn sentry_layout(prefix: [u8; 3], nodes: &[u32]) -> Res<BTreeMap<u32, NodeEdit>> {
    for needed in std::iter::once(PRIVATE_NODE).chain(SENTRY_NODES) {
        if !nodes.contains(&needed) {
            return Err(format!("the sentry layout needs node {needed}"));
        }
    }
    let private = relay_address(prefix, PRIVATE_NODE)?;
    let sentries: Vec<String> = SENTRY_NODES
        .iter()
        .map(|k| relay_address(prefix, *k))
        .collect::<Res<_>>()?;
    let mut out = BTreeMap::new();
    for &k in nodes {
        let mut set = BTreeMap::new();
        let peers: Vec<u32> = if k == PRIVATE_NODE {
            set.insert("relayRole".to_owned(), json!("private"));
            set.insert("sentries".to_owned(), json!(sentries));
            SENTRY_NODES.to_vec()
        } else if SENTRY_NODES.contains(&k) {
            set.insert("relayRole".to_owned(), json!("sentry"));
            set.insert("hiddenPeers".to_owned(), json!([private]));
            nodes.iter().copied().filter(|n| *n != k).collect()
        } else {
            nodes
                .iter()
                .copied()
                .filter(|n| *n != k && *n != PRIVATE_NODE)
                .collect()
        };
        out.insert(
            k,
            NodeEdit {
                p2p: P2pEdit {
                    set,
                    remove: Vec::new(),
                },
                peers,
            },
        );
    }
    Ok(out)
}

/// The `blacklist` of each node's relay for a partition into `groups`: the relay and failover
/// forger addresses of every node outside its own group. A node in no group is its own side.
pub fn blacklists(
    prefix: [u8; 3],
    groups: &[Vec<u32>],
    nodes: &[u32],
) -> Res<BTreeMap<u32, P2pEdit>> {
    let group_of = |k: u32| groups.iter().position(|g| g.contains(&k));
    let mut out = BTreeMap::new();
    for &k in nodes {
        let mut list = Vec::new();
        for &other in nodes {
            let apart = other != k && (group_of(other).is_none() || group_of(other) != group_of(k));
            if apart {
                list.push(relay_address(prefix, other)?);
                list.push(forger_address(prefix, other)?);
            }
        }
        let mut set = BTreeMap::new();
        set.insert("blacklist".to_owned(), json!(list));
        out.insert(
            k,
            P2pEdit {
                set,
                remove: Vec::new(),
            },
        );
    }
    Ok(out)
}

/// The edit that undoes a partition.
pub fn heal() -> P2pEdit {
    P2pEdit {
        set: BTreeMap::new(),
        remove: vec!["blacklist".to_owned()],
    }
}

/// Apply `edit` to the options of the `heartwood-p2p` plugin of the relay profile in `app`
/// (`app.json`). An error when the file has no such plugin.
pub fn apply(app: &mut Value, edit: &P2pEdit) -> Res<()> {
    let plugins = app
        .pointer_mut("/relay/plugins")
        .and_then(Value::as_array_mut)
        .ok_or("app.json has no relay profile")?;
    let p2p = plugins
        .iter_mut()
        .find(|p| p.get("package").and_then(Value::as_str) == Some("heartwood-p2p"))
        .ok_or("the relay profile has no heartwood-p2p plugin")?;
    let options = p2p
        .as_object_mut()
        .ok_or("the p2p plugin is not an object")?
        .entry("options")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("the p2p options are not an object")?;
    for key in &edit.remove {
        options.remove(key);
    }
    for (key, value) in &edit.set {
        options.insert(key.clone(), value.clone());
    }
    Ok(())
}

/// The peers of `peers.json` kept for a node: `list` filtered to the entries of `keep` (the
/// nodes by number, through their `ip`).
pub fn filter_peers(list: &Value, prefix: [u8; 3], keep: &[u32]) -> Res<Value> {
    let entries = list
        .get("list")
        .and_then(Value::as_array)
        .ok_or("peers.json has no list")?;
    let wanted: Vec<String> = keep
        .iter()
        .map(|k| relay_address(prefix, *k))
        .collect::<Res<_>>()?;
    let kept: Vec<Value> = entries
        .iter()
        .filter(|e| {
            e.get("ip")
                .and_then(Value::as_str)
                .is_some_and(|ip| wanted.iter().any(|w| w == ip))
        })
        .cloned()
        .collect();
    Ok(json!({ "list": kept }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: [u8; 3] = [127, 0, 0];

    fn app() -> Value {
        json!({ "relay": { "plugins": [
            { "package": "heartwood-logger" },
            { "package": "heartwood-p2p", "options": { "remoteAccess": ["127.0.0.15"], "devnet": { "addressing": "alias" } } } ] } })
    }

    #[test]
    fn the_sentry_layout_hides_node_five_behind_nodes_six_and_seven() {
        let layout = sentry_layout(P, &[1, 2, 3, 4, 5, 6, 7]).unwrap();
        let five = &layout[&5];
        assert_eq!(five.p2p.set["relayRole"], "private");
        assert_eq!(
            five.p2p.set["sentries"],
            json!(["127.0.0.16", "127.0.0.17"])
        );
        assert_eq!(five.peers, vec![6, 7]);
        for k in [6, 7] {
            assert_eq!(layout[&k].p2p.set["relayRole"], "sentry");
            assert_eq!(layout[&k].p2p.set["hiddenPeers"], json!(["127.0.0.15"]));
            assert!(
                layout[&k].peers.contains(&5),
                "a sentry keeps the private relay as a peer"
            );
        }
        for k in 1..=4 {
            assert!(layout[&k].p2p.set.is_empty());
            assert!(
                !layout[&k].peers.contains(&5),
                "node {k} must not list the private relay"
            );
            assert_eq!(layout[&k].peers.len(), 5);
        }
        assert!(sentry_layout(P, &[1, 2, 3, 4, 5]).is_err());
    }

    #[test]
    fn a_partition_blacklists_the_other_side_in_both_directions() {
        let lists = blacklists(P, &[vec![1, 2, 5], vec![3, 4]], &[1, 2, 3, 4, 5]).unwrap();
        let of = |k: u32| {
            lists[&k].set["blacklist"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of(1),
            vec!["127.0.0.13", "127.0.0.113", "127.0.0.14", "127.0.0.114"]
        );
        assert_eq!(
            of(3),
            vec![
                "127.0.0.11",
                "127.0.0.111",
                "127.0.0.12",
                "127.0.0.112",
                "127.0.0.15",
                "127.0.0.115"
            ]
        );
        for a in [1, 2, 5] {
            for b in [3, 4] {
                assert!(of(a).contains(&relay_address(P, b).unwrap()));
                assert!(of(b).contains(&relay_address(P, a).unwrap()));
            }
        }
        assert!(!of(1).contains(&"127.0.0.12".to_owned()));
    }

    #[test]
    fn edits_set_and_remove_options_and_a_heal_leaves_the_rest() {
        let mut doc = app();
        let lists = blacklists(P, &[vec![1], vec![2]], &[1, 2]).unwrap();
        apply(&mut doc, &lists[&1]).unwrap();
        assert_eq!(
            doc["relay"]["plugins"][1]["options"]["blacklist"],
            json!(["127.0.0.12", "127.0.0.112"])
        );
        apply(&mut doc, &heal()).unwrap();
        let options = &doc["relay"]["plugins"][1]["options"];
        assert!(options.get("blacklist").is_none());
        assert_eq!(options["remoteAccess"], json!(["127.0.0.15"]));
        assert!(apply(&mut json!({ "relay": { "plugins": [] } }), &heal()).is_err());
    }

    #[test]
    fn peers_are_filtered_by_address() {
        let list = json!({ "list": (1..=3).map(|k| json!({ "ip": format!("127.0.0.{}", 10 + k), "port": 27668, "nodeId": "x" })).collect::<Vec<_>>() });
        let kept = filter_peers(&list, P, &[1, 3]).unwrap();
        assert_eq!(kept["list"].as_array().unwrap().len(), 2);
        assert!(filter_peers(&json!({}), P, &[1]).is_err());
    }
}
