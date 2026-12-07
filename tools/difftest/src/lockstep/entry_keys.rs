//! The finality keys of the first milestone entry of a lockstep chain, in the form of the devnet's
//! `--milestone-entry 1:KEY=VALUE`.
//!
//! A scenario file names them in the member `milestone`, one text per key:
//!
//! ```text
//! "milestone": ["1:finality.fieldsFrom=true", "1:finality.rulesFrom=true",
//!               "1:finality.stallAlertRounds=1", "1:finality.stallPauseRounds=2"]
//! ```
//!
//! The height is 1: a lockstep chain has the one entry. A switch is `true` or `false`; a threshold, a
//! cadence (`finality.electionCheckRounds`) or a penalty length (`finality.jailElectionChecks`,
//! `finality.withheldRounds`) is a whole number from 1 to 4,294,967,295. Both engines read
//! the same keys: the rules model through its configuration loader (`model_bridge.py`), the state
//! machine through the milestone loader of the node (`StateEngine`), and a combination either loader
//! refuses stops the run before a block is made.

use serde_json::{Map, Value};

use crate::n1::Res;

/// The keys a lockstep chain carries: the two switches, the cadence of the election check, the two
/// thresholds of the stall rule and the two lengths of the penalties (the jail `J` in election checks,
/// the withheld period `R` in rounds), in the order of the node's key table. The rules model carries
/// no evidence, so the two lengths act only on a chain the state machine leads.
pub const KEYS: [&str; 7] = [
    "finality.fieldsFrom",
    "finality.rulesFrom",
    "finality.electionCheckRounds",
    "finality.stallAlertRounds",
    "finality.stallPauseRounds",
    "finality.jailElectionChecks",
    "finality.withheldRounds",
];

/// Whether `key` takes a whole number rather than a switch.
fn is_number(key: &str) -> bool {
    key.ends_with("Rounds") || key.ends_with("Checks")
}

/// One value of an entry key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyValue {
    /// A switch.
    Switch(bool),
    /// A threshold, in rounds.
    Rounds(u32),
}

/// The finality keys of the first entry; empty for a chain without any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryKeys(Vec<(String, KeyValue)>, u8);

impl EntryKeys {
    /// Read the texts `1:KEY=VALUE` of a scenario's `milestone` member.
    pub fn parse(items: &[String]) -> Res<EntryKeys> {
        let mut keys: Vec<(String, KeyValue)> = Vec::new();
        for item in items {
            let (height, rest) = item
                .split_once(':')
                .ok_or_else(|| format!("{item:?}: expected 1:KEY=VALUE"))?;
            if height != "1" {
                return Err(format!(
                    "{item:?}: a lockstep chain has the entry at height 1 only"
                ));
            }
            let (key, value) = rest
                .split_once('=')
                .ok_or_else(|| format!("{item:?}: expected 1:KEY=VALUE"))?;
            if !KEYS.contains(&key) {
                return Err(format!(
                    "{item:?}: {key} is not a key a lockstep chain carries ({})",
                    KEYS.join(", ")
                ));
            }
            if keys.iter().any(|(k, _)| k == key) {
                return Err(format!("{key} is set twice"));
            }
            let value = if is_number(key) {
                let rounds: u32 = value
                    .parse()
                    .ok()
                    .filter(|n: &u32| *n >= 1 && !value.starts_with('0'))
                    .ok_or_else(|| format!("{item:?}: a whole number from 1"))?;
                KeyValue::Rounds(rounds)
            } else {
                match value {
                    "true" => KeyValue::Switch(true),
                    "false" => KeyValue::Switch(false),
                    _ => return Err(format!("{item:?}: true or false")),
                }
            };
            keys.push((key.to_owned(), value));
        }
        keys.sort_by_key(|(key, _)| KEYS.iter().position(|k| k == key));
        Ok(EntryKeys(keys, 0))
    }

    /// The same keys on a chain whose first entry also turns on the switches of the asset release
    /// for the milestones 1 to `ac` (0: none), with their parameters and surcharges: the chains of
    /// the asset mix. The rules model's bridge reads none of it, so only a chain the state machine
    /// leads takes it.
    pub fn with_assets(mut self, ac: u8) -> EntryKeys {
        self.1 = ac.min(4);
        self
    }

    /// The milestone up to which the first entry turns the asset release on (0: it does not).
    pub fn assets(&self) -> u8 {
        self.1
    }

    /// Whether no key is set.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `key` is set to `true`.
    pub fn switch_is_on(&self, key: &str) -> bool {
        self.0
            .iter()
            .any(|(k, v)| k == key && *v == KeyValue::Switch(true))
    }

    /// The number of rounds `key` is set to, if it is set.
    pub fn rounds(&self, key: &str) -> Option<u32> {
        self.0.iter().find_map(|(k, v)| match v {
            KeyValue::Rounds(n) if k == key => Some(*n),
            _ => None,
        })
    }

    /// The members of the milestone entry, each followed by a comma: text to put into the JSON object of
    /// the entry at height 1.
    pub fn json_members(&self) -> String {
        let mut out = String::new();
        for (key, value) in &self.0 {
            out.push_str(&match value {
                KeyValue::Switch(on) => format!("\"{key}\":{on},"),
                KeyValue::Rounds(n) => format!("\"{key}\":{n},"),
            });
        }
        out
    }

    /// The keys as the object the rules model's bridge reads (`finality` of its `init` request).
    pub fn request(&self) -> Value {
        let mut object = Map::new();
        for (key, value) in &self.0 {
            object.insert(
                key.clone(),
                match value {
                    KeyValue::Switch(on) => Value::from(*on),
                    KeyValue::Rounds(n) => Value::from(*n),
                },
            );
        }
        Value::Object(object)
    }

    /// The keys as the texts a scenario file holds.
    pub fn texts(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|(key, value)| match value {
                KeyValue::Switch(on) => format!("1:{key}={on}"),
                KeyValue::Rounds(n) => format!("1:{key}={n}"),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(items: &[&str]) -> Res<EntryKeys> {
        EntryKeys::parse(&items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn the_keys_are_read_in_the_form_of_the_devnet_option_and_kept_in_the_order_of_the_key_table() {
        let keys = parse(&[
            "1:finality.stallPauseRounds=2",
            "1:finality.rulesFrom=true",
            "1:finality.fieldsFrom=true",
            "1:finality.stallAlertRounds=1",
        ])
        .expect("keys");
        assert_eq!(
            keys.texts(),
            [
                "1:finality.fieldsFrom=true",
                "1:finality.rulesFrom=true",
                "1:finality.stallAlertRounds=1",
                "1:finality.stallPauseRounds=2"
            ]
        );
        assert_eq!(
            keys.json_members(),
            "\"finality.fieldsFrom\":true,\"finality.rulesFrom\":true,\"finality.stallAlertRounds\":1,\"finality.stallPauseRounds\":2,"
        );
        assert!(keys.switch_is_on("finality.rulesFrom"));
        assert!(!EntryKeys::default().switch_is_on("finality.rulesFrom"));
        assert_eq!(keys.request()["finality.stallPauseRounds"], 2);
        assert_eq!(keys.rounds("finality.stallAlertRounds"), Some(1));
        assert_eq!(keys.rounds("finality.electionCheckRounds"), None);
        assert_eq!(keys.rounds("finality.rulesFrom"), None);
    }

    #[test]
    fn a_text_that_is_not_the_form_is_refused_with_its_reason() {
        for (text, part) in [
            ("finality.rulesFrom=true", "expected 1:KEY=VALUE"),
            ("2:finality.rulesFrom=true", "height 1 only"),
            ("1:finality.rulesFrom", "expected 1:KEY=VALUE"),
            ("1:finality.reach=3", "not a key a lockstep chain carries"),
            ("1:finality.jailElectionChecks=0", "from 1"),
            ("1:finality.withheldRounds=true", "from 1"),
            ("1:finality.rulesFrom=yes", "true or false"),
            ("1:finality.stallPauseRounds=0", "from 1"),
            ("1:finality.stallPauseRounds=x", "from 1"),
        ] {
            let error = parse(&[text]).expect_err(text);
            assert!(error.contains(part), "{text}: {error}");
        }
        assert!(parse(&["1:finality.rulesFrom=true", "1:finality.rulesFrom=false"]).is_err());
    }

    #[test]
    fn the_cadence_of_the_election_check_is_a_key_in_its_place_of_the_table() {
        let keys = parse(&[
            "1:finality.stallAlertRounds=1",
            "1:finality.electionCheckRounds=2",
            "1:finality.rulesFrom=true",
        ])
        .expect("keys");
        assert_eq!(
            keys.texts(),
            [
                "1:finality.rulesFrom=true",
                "1:finality.electionCheckRounds=2",
                "1:finality.stallAlertRounds=1"
            ]
        );
        assert_eq!(keys.request()["finality.electionCheckRounds"], 2);
        assert!(parse(&["1:finality.electionCheckRounds=0"]).is_err());
    }

    #[test]
    fn the_lengths_of_the_penalties_are_keys_in_their_place_of_the_table() {
        let keys = parse(&[
            "1:finality.withheldRounds=1",
            "1:finality.rulesFrom=true",
            "1:finality.jailElectionChecks=1",
            "1:finality.electionCheckRounds=1",
        ])
        .expect("keys");
        assert_eq!(
            keys.texts(),
            [
                "1:finality.rulesFrom=true",
                "1:finality.electionCheckRounds=1",
                "1:finality.jailElectionChecks=1",
                "1:finality.withheldRounds=1"
            ]
        );
        assert_eq!(
            keys.json_members(),
            "\"finality.rulesFrom\":true,\"finality.electionCheckRounds\":1,\"finality.jailElectionChecks\":1,\"finality.withheldRounds\":1,"
        );
        assert_eq!(keys.rounds("finality.jailElectionChecks"), Some(1));
        assert_eq!(keys.rounds("finality.withheldRounds"), Some(1));
        assert!(parse(&["1:finality.jailElectionChecks=true"]).is_err());
    }

    #[test]
    fn no_text_is_no_key() {
        assert!(parse(&[]).expect("none").is_empty());
    }
}
