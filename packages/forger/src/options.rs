//! The forger component's options: its entry's `options` object in `app.json`.
//!
//! | Key | Value | Default |
//! |---|---|---|
//! | `relays` | one to three relays, in order: `[{address, port, nodeId}]`, each address an IP address literal, each port from 1 to 65535 (a number or its decimal text) and each `nodeId` 64 lowercase hexadecimal digits: the id of the relay's node key. The id is mandatory: the forger signs nothing for a relay it cannot name | none: the forger does not start without relays |
//! | `delay` | milliseconds to wait before each attempt to forge, a debugging aid | 0 |
//! | `localAddress` | the IP address the forger's sockets are bound to | none |
//!
//! Other keys are allowed and ignored, except `hosts`, the earlier name of `relays`, which is
//! refused so that an options file written for the earlier release cannot start a forger that
//! dials nobody it has named.

use std::net::IpAddr;
use std::time::Duration;

use heartwood_p2p::tls::NodeId;
use serde_json::{Map, Value};

use crate::errors::OptionsError;

/// The most relays a forger names.
pub const MAX_RELAYS: usize = 3;

/// A relay the forger connects to: `wss://<address>:<port>/`, whose key must hash to `node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayHost {
    /// The relay's address as configured, an IP literal as the reference's schema requires: the
    /// text that the log lines, the errors and `emitEvent`'s local host rule use.
    pub hostname: String,
    /// The address parsed from `hostname`, which the sessions connect to.
    pub address: IpAddr,
    /// The relay's peer-to-peer port.
    pub port: u16,
    /// The id the relay's key must hash to; a relay whose key does not is refused before the
    /// forger signs anything.
    pub node_id: NodeId,
}

impl RelayHost {
    /// The relay at `hostname` and `port` with the node id `node_id`; `None` when `hostname` is
    /// not an IP address.
    pub fn new(hostname: &str, port: u16, node_id: NodeId) -> Option<RelayHost> {
        let address = hostname.parse().ok()?;
        let hostname = hostname.to_owned();
        Some(RelayHost {
            hostname,
            address,
            port,
            node_id,
        })
    }
}

/// The forger component's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The relays, in the order host selection tries them: one to three.
    pub relays: Vec<RelayHost>,
    /// The wait before each attempt to forge.
    pub delay: Duration,
    /// The address the forger's sockets are bound to.
    pub local_address: Option<IpAddr>,
}

impl Options {
    /// The options in `value`, the component's `options` object. `null` or absent has no
    /// relays, which is refused.
    pub fn from_json(value: &Value) -> Result<Options, OptionsError> {
        let empty = Map::new();
        let object = match value {
            Value::Null => &empty,
            Value::Object(object) => object,
            _ => return Err(invalid("options", "must be an object")),
        };
        if object.contains_key("hosts") {
            return Err(invalid("hosts", "is now called relays and needs node ids"));
        }
        let relays = match object.get("relays") {
            Some(Value::Array(relays)) => (relays.iter().enumerate())
                .map(|(index, relay)| relay_host(index, relay))
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(invalid("relays", "must be an array")),
            None => return Err(invalid("relays", "must name one to three relays")),
        };
        if !(1..=MAX_RELAYS).contains(&relays.len()) {
            return Err(invalid("relays", "must name one to three relays"));
        }
        for (index, relay) in relays.iter().enumerate() {
            let mut earlier = relays.iter().take(index);
            let repeated = earlier.clone().any(|other| other.node_id == relay.node_id);
            let same_place = earlier.any(|o| (o.address, o.port) == (relay.address, relay.port));
            if repeated || same_place {
                return Err(invalid(&format!("relays[{index}]"), "is listed twice"));
            }
        }
        let delay = match object.get("delay") {
            None | Some(Value::Null) => Duration::ZERO,
            Some(value) => Duration::from_millis(
                whole_number(value)
                    .ok_or_else(|| invalid("delay", "must be whole milliseconds"))?,
            ),
        };
        let local_address = match object.get("localAddress") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(
                text.parse()
                    .map_err(|_| invalid("localAddress", "must be an IP address"))?,
            ),
            Some(_) => return Err(invalid("localAddress", "must be an IP address")),
        };
        Ok(Options {
            relays,
            delay,
            local_address,
        })
    }
}

fn invalid(key: &str, reason: &str) -> OptionsError {
    OptionsError::Invalid {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

fn relay_host(index: usize, value: &Value) -> Result<RelayHost, OptionsError> {
    let key = |field: &str| format!("relays[{index}].{field}");
    let Value::Object(relay) = value else {
        return Err(invalid(&format!("relays[{index}]"), "must be an object"));
    };
    let address = (relay.get("address").and_then(Value::as_str))
        .ok_or_else(|| invalid(&key("address"), "must be an IP address"))?;
    let port = (relay.get("port"))
        .and_then(port)
        .ok_or_else(|| invalid(&key("port"), "must be a port from 1 to 65535"))?;
    let node_id = (relay.get("nodeId").and_then(Value::as_str))
        .and_then(NodeId::from_hex)
        .ok_or_else(|| invalid(&key("nodeId"), "must be 64 lowercase hexadecimal digits"))?;
    RelayHost::new(address, port, node_id)
        .ok_or_else(|| invalid(&key("address"), "must be an IP address"))
}

/// A port from 1 to 65535: a number, or its decimal text, as the reference's schema converts it.
fn port(value: &Value) -> Option<u16> {
    whole_number(value)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port >= 1)
}

/// A whole number of at least 0: a JSON number without a fraction, or its decimal text.
fn whole_number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64().or_else(|| {
            let float = number.as_f64()?;
            // A float with no fraction, below 2^53, is exactly that integer.
            (float >= 0.0 && float.fract() == 0.0 && float < 9_007_199_254_740_992.0)
                .then_some(float as u64)
        }),
        Value::String(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
            text.parse().ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ID_A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const ID_B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

    fn id(text: &str) -> NodeId {
        NodeId::from_hex(text).unwrap()
    }

    #[test]
    fn relays_delay_and_the_local_address_are_read() {
        let value = json!({
            "relays": [
                {"address": "127.0.0.11", "port": 6002, "nodeId": ID_A},
                {"address": "::1", "port": "6003", "nodeId": ID_B},
            ],
            "delay": 250,
            "localAddress": "127.0.0.111",
            "unknown": true,
        });
        let options = Options::from_json(&value).unwrap();
        assert_eq!(
            options.relays,
            [
                RelayHost::new("127.0.0.11", 6002, id(ID_A)).unwrap(),
                RelayHost::new("::1", 6003, id(ID_B)).unwrap(),
            ]
        );
        assert_eq!(options.delay, Duration::from_millis(250));
        assert_eq!(options.local_address, Some("127.0.0.111".parse().unwrap()));
        let spelled =
            json!({"relays": [{"address": "0:0:0:0:0:0:0:1", "port": 1, "nodeId": ID_A}]});
        let spelled = Options::from_json(&spelled).unwrap();
        assert_eq!(
            spelled.relays[0].hostname, "0:0:0:0:0:0:0:1",
            "as configured"
        );
        assert_eq!(spelled.relays[0].address, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(spelled.delay, Duration::ZERO);
        assert_eq!(spelled.local_address, None);
    }

    #[test]
    fn a_relay_without_a_node_id_is_refused_and_so_is_no_relay() {
        let relay = |extra: Value| {
            let mut relay = json!({"address": "127.0.0.1", "port": 6002});
            relay
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({"relays": [relay]})
        };
        assert!(Options::from_json(&relay(json!({"nodeId": ID_A}))).is_ok());
        for bad in [
            relay(json!({})),
            relay(json!({"nodeId": null})),
            relay(json!({"nodeId": "aa"})),
            relay(json!({"nodeId": ID_A.to_uppercase()})),
            relay(json!({"nodeId": 7})),
        ] {
            let error = Options::from_json(&bad).unwrap_err().to_string();
            assert!(error.contains("nodeId"), "{bad}: {error}");
        }
        for none in [Value::Null, json!({}), json!({"relays": []})] {
            let error = Options::from_json(&none).unwrap_err().to_string();
            assert!(error.contains("relays"), "{none}: {error}");
        }
    }

    #[test]
    fn an_options_file_of_the_earlier_release_is_refused_by_name() {
        let old = json!({"hosts": [{"hostname": "127.0.0.1", "port": 4002}]});
        let error = Options::from_json(&old).unwrap_err().to_string();
        assert!(
            error.contains("hosts") && error.contains("relays"),
            "{error}"
        );
    }

    #[test]
    fn at_most_three_relays_and_none_twice() {
        let at = |n: u8, id: &str| json!({"address": format!("127.0.0.{n}"), "port": 6002, "nodeId": id});
        let id_n = |n: u8| format!("{n:02x}{}", "0".repeat(62));
        let three: Vec<Value> = (1..=3).map(|n| at(n, &id_n(n))).collect();
        assert_eq!(
            Options::from_json(&json!({"relays": three}))
                .unwrap()
                .relays
                .len(),
            3
        );
        let four: Vec<Value> = (1..=4).map(|n| at(n, &id_n(n))).collect();
        assert!(Options::from_json(&json!({"relays": four})).is_err());
        let same_id = json!({"relays": [at(1, ID_A), at(2, ID_A)]});
        assert!(Options::from_json(&same_id).is_err());
        let same_place = json!({"relays": [at(1, ID_A), at(1, ID_B)]});
        assert!(Options::from_json(&same_place).is_err());
    }

    #[test]
    fn values_the_schema_refuses_are_refused() {
        let ok = |address: &str, port: Value| json!({"relays": [{"address": address, "port": port, "nodeId": ID_A}]});
        for value in [
            json!([]),
            json!({"relays": {}}),
            ok("localhost", json!(6002)),
            ok("127.0.0.1/8", json!(6002)),
            ok("::1/128", json!(6002)),
            ok("127.0.0.1", json!(0)),
            ok("127.0.0.1", json!(65536)),
            ok("127.0.0.1", json!(6002.5)),
            json!({"relays": [{"address": "127.0.0.1", "nodeId": ID_A}]}),
            json!({"relays": [{"address": "127.0.0.1", "port": 1, "nodeId": ID_A}], "delay": -1}),
            json!({"relays": [{"address": "127.0.0.1", "port": 1, "nodeId": ID_A}], "delay": "soon"}),
            json!({"relays": [{"address": "127.0.0.1", "port": 1, "nodeId": ID_A}], "localAddress": "here"}),
        ] {
            assert!(Options::from_json(&value).is_err(), "{value} was accepted");
        }
    }
}
