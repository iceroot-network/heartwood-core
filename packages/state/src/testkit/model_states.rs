//! CSD-2 against the reference model (`tools/idref`): the states of the model at the heights of the
//! specification's section records (class I12, `csd2_sections`), dumped to
//! `tests/data/csd2-states.txt` by `tests/data/make-csd2-states.py`, are built here as Rust states
//! and their sections must equal the records' byte lengths and hashes, and their height digests the
//! records' digests. The chain digests of the `chain_replay` records are folded from the heights'
//! digests with the Rust hash. Public keys come from the vector fixture by key id.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, Name, SchemeId};

use super::Parts;
use crate::accounts::{Account, AuthRecord, VoteEntry};
use crate::digest::{self, SECTION_NAMES};
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::machine::Tip;
use crate::names::NameRecord;
use crate::round_state::{MissedSlot, RoundState};
use crate::supply::{RootCounters, SupplyCounters, SupplyLedger};
use crate::validators::{
    KeyRecord, Production, ShareTerms, ValidatorKeys, ValidatorRecord, ValidatorStatus,
};

const STATES: &str = include_str!("../../tests/data/csd2-states.txt");
const FIXTURE: &str = include_str!("../../../../vectors/id/fixtures/signatures.json");
const I12: &str = include_str!("../../../../vectors/id/I12.jsonl");

/// The public keys of the vector fixture by key id.
fn keys_by_id() -> BTreeMap<[u8; 32], AnyPublicKey> {
    let body = FIXTURE
        .split("\"keys\": {")
        .nth(1)
        .and_then(|rest| rest.split("\n  }").next())
        .expect("the keys of the fixture");
    let mut keys = BTreeMap::new();
    for line in body.lines() {
        let Some(hex_key) = line.trim().trim_end_matches(',').split("\": \"").nth(1) else {
            continue;
        };
        let bytes = hex::decode(hex_key.trim_end_matches('"')).expect("a hex key");
        let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).expect("a key");
        keys.insert(key.key_id().0, key);
    }
    keys
}

fn hex32(text: &str) -> [u8; 32] {
    hex::decode_array::<32>(text).expect("32 bytes of hex")
}

fn amount(text: &str) -> Amount {
    Amount::new(text.parse::<u128>().expect("an amount"))
}

fn number(text: &str) -> u32 {
    text.parse::<u32>().expect("a number")
}

fn items(text: &str) -> Vec<&str> {
    if text == "-" {
        Vec::new()
    } else {
        text.split(',').collect()
    }
}

struct Builder<'a> {
    keys: &'a BTreeMap<[u8; 32], AnyPublicKey>,
}

impl Builder<'_> {
    fn key(&self, kid: &str) -> AnyPublicKey {
        self.keys
            .get(&hex32(kid))
            .unwrap_or_else(|| panic!("the fixture holds no key with id {kid}"))
            .clone()
    }

    fn account(&self, fields: &[&str]) -> Account {
        let mut account = Account::empty(Address::from_bytes(hex32(fields[1])));
        account.set_nonce(fields[2].parse().expect("a nonce"));
        for balance in items(fields[3]) {
            let (asset, value) = balance.split_once(':').expect("asset:amount");
            account
                .credit(AssetId::from_bytes(hex32(asset)), amount(value))
                .expect("balance");
        }
        let auth: Vec<&str> = fields[4].split(':').collect();
        account.set_auth(match auth[0] {
            "-" => AuthRecord::None,
            "k" => AuthRecord::Key(self.key(auth[1])),
            "s" => AuthRecord::KeyAndSecond {
                account: self.key(auth[1]),
                second: self.key(auth[2]),
            },
            "m" => AuthRecord::Multisig {
                threshold: auth[1].parse().expect("a threshold"),
                members: auth[2].split(',').map(|kid| self.key(kid)).collect(),
            },
            other => panic!("unknown auth form {other}"),
        });
        if fields[5] != "-" {
            account.set_name(Some(Name::new(fields[5]).expect("a name")));
        }
        let vote = items(fields[6]);
        if !vote.is_empty() {
            account.set_vote(Some(
                vote.iter()
                    .map(|entry| {
                        let (validator, bp) = entry.split_once(':').expect("name:bp");
                        VoteEntry {
                            validator: Name::new(validator).expect("a name"),
                            basis_points: bp.parse().expect("basis points"),
                        }
                    })
                    .collect(),
            ));
        }
        if fields[7] == "1" {
            account.mark_validator();
        }
        account
    }

    fn validator(&self, fields: &[&str]) -> ValidatorRecord {
        let keyed = |text: &str| {
            let (kid, since) = text.split_once(':').expect("kid:since");
            KeyRecord {
                key: self.key(kid),
                since: number(since),
            }
        };
        let pending = (fields[5] != "-").then(|| {
            let parts: Vec<&str> = fields[5].split(':').collect();
            (
                KeyRecord {
                    key: self.key(parts[0]),
                    since: number(parts[1]),
                },
                number(parts[2]),
            )
        });
        let terms = (fields[8] != "-").then(|| {
            let parts: Vec<&str> = fields[8].split(':').collect();
            ShareTerms {
                share_bp: parts[0].parse().expect("share"),
                interval_days: parts[1].parse().expect("days"),
                payout: Address::from_bytes(hex32(parts[2])),
                changed_at: number(parts[3]),
            }
        });
        ValidatorRecord {
            account: Address::from_bytes(hex32(fields[1])),
            name: Name::new(fields[2]).expect("a name"),
            keys: ValidatorKeys {
                consensus: keyed(fields[3]),
                node: keyed(fields[4]),
                pending_consensus: pending,
            },
            status: match fields[6] {
                "0" => ValidatorStatus::Active,
                "1" => ValidatorStatus::ResignedTemporarily,
                _ => ValidatorStatus::ResignedPermanently,
            },
            resigned: number(fields[7]),
            terms,
            registered: number(fields[9]),
            production: Production {
                produced: number(fields[10]),
                forged_fees: amount(fields[11]),
                burned_fees: amount(fields[12]),
                forged_rewards: amount(fields[13]),
                donations: amount(fields[14]),
                last_block: (fields[15] != "-").then(|| hex32(fields[15])),
            },
        }
    }
}

/// One dumped state: its chain, height, what the model's CSD-2 gives for it, and the lines that
/// make it.
struct Dumped {
    chain: String,
    height: u32,
    expect: Vec<String>,
    lines: Vec<Vec<&'static str>>,
}

fn dumped_states() -> Vec<Dumped> {
    let mut states: Vec<Dumped> = Vec::new();
    for line in STATES.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields[0] == "state" {
            states.push(Dumped {
                chain: fields[1].to_string(),
                height: number(fields[2]),
                expect: Vec::new(),
                lines: Vec::new(),
            });
        } else if fields[0] == "expect" {
            states.last_mut().expect("a state line first").expect =
                fields[1..].iter().map(|f| f.to_string()).collect();
        } else {
            states
                .last_mut()
                .expect("a state line first")
                .lines
                .push(fields);
        }
    }
    states
}

fn build(keys: &BTreeMap<[u8; 32], AnyPublicKey>, lines: &[Vec<&str>]) -> Parts {
    let builder = Builder { keys };
    let mut ledger = Ledger::new();
    let mut tip = None;
    let mut round = RoundState::new();
    let mut missed = Vec::new();
    let mut counters = BTreeMap::new();
    {
        let parts = ledger.parts_mut();
        for fields in lines {
            match fields[0] {
                "tip" => {
                    tip = Some(Tip {
                        height: number(fields[1]),
                        id: BlockId::from_bytes(hex32(fields[2])),
                        timestamp: number(fields[3]),
                    });
                }
                "supply" => {
                    let asset = AssetId::from_bytes(hex32(fields[1]));
                    counters.insert(
                        asset,
                        SupplyCounters {
                            issued: amount(fields[2]),
                            burned: amount(fields[3]),
                            migrated_out: amount(fields[4]),
                            hosted: amount(fields[5]),
                            root: asset.is_root().then(|| RootCounters {
                                block_rewards: amount(fields[6]),
                                burned_fees: amount(fields[7]),
                                donations: amount(fields[8]),
                            }),
                        },
                    );
                }
                "round" => {
                    let accounts = |text: &str| -> Vec<Address> {
                        items(text)
                            .into_iter()
                            .map(|a| Address::from_bytes(hex32(a)))
                            .collect()
                    };
                    let produced = items(fields[4])
                        .into_iter()
                        .map(|entry| {
                            let (account, blocks) = entry.split_once(':').expect("account:blocks");
                            (Address::from_bytes(hex32(account)), number(blocks))
                        })
                        .collect();
                    round = RoundState::from_parts(
                        number(fields[1]),
                        accounts(fields[2]),
                        accounts(fields[3]),
                        produced,
                    );
                }
                "missed" => {
                    missed = items(fields[1])
                        .into_iter()
                        .map(|entry| {
                            let (start, account) = entry.split_once(':').expect("start:account");
                            MissedSlot {
                                start_time: number(start),
                                account: Address::from_bytes(hex32(account)),
                            }
                        })
                        .collect();
                }
                "account" => {
                    let account = builder.account(fields);
                    parts
                        .vote_weights
                        .account_changed(None, Some(&account))
                        .expect("vote weights");
                    parts.accounts.put(account).expect("an account");
                }
                "validator" => {
                    parts.validators.put(builder.validator(fields));
                }
                "keyindex" => {
                    for membership in fields[2].split(',') {
                        let (code, holder) = membership.split_once(':').expect("code:holder");
                        let role = MembershipRole::from_code(code.parse().expect("a code"))
                            .expect("a role");
                        parts.key_index.add(
                            KeyId(hex32(fields[1])),
                            Membership {
                                role,
                                holder: Address::from_bytes(hex32(holder)),
                            },
                        );
                    }
                }
                "name" => {
                    parts.names.set(
                        Name::new(fields[1]).expect("a name"),
                        Some(NameRecord {
                            holder: Address::from_bytes(hex32(fields[2])),
                            registered_at: number(fields[3]),
                            transfer_count: number(fields[4]),
                            last_claim_at: number(fields[5]),
                        }),
                    );
                }
                other => panic!("unknown line {other}"),
            }
        }
        *parts.supply = SupplyLedger::from_counters(counters).expect("counters");
    }
    Parts {
        ledger,
        round,
        missed,
        tip: tip.expect("a tip line"),
    }
}

/// The text of the string field `"name":"..."` of a record line, starting the search at `from`.
fn string_after<'a>(line: &'a str, from: usize, name: &str) -> (&'a str, usize) {
    let marker = format!("\"{name}\":\"");
    let start = line[from..]
        .find(&marker)
        .map(|at| from + at + marker.len())
        .expect("field");
    let end = start + line[start..].find('"').expect("closing quote");
    (&line[start..end], end)
}

fn number_after(line: &str, from: usize, name: &str) -> (u64, usize) {
    let marker = format!("\"{name}\":");
    let start = line[from..]
        .find(&marker)
        .map(|at| from + at + marker.len())
        .expect("field");
    let end = start
        + line[start..]
            .find(|c: char| !c.is_ascii_digit())
            .expect("end");
    (line[start..end].parse().expect("a number"), end)
}

#[test]
fn the_sections_of_every_model_state_equal_the_vector_records() {
    let keys = keys_by_id();
    let states = dumped_states();
    let mut checked = 0;
    let mut height_digests: BTreeMap<(String, u32), String> = BTreeMap::new();
    for Dumped {
        chain,
        height,
        lines,
        expect,
    } in states.iter().filter(|d| !d.chain.starts_with("synthetic"))
    {
        let state = build(&keys, lines).into_state();
        assert_eq!(state.height(), *height);
        let model = digest::csd2(&state).expect("a digest");
        assert_eq!(
            expect[0],
            model
                .section_hashes
                .iter()
                .map(|h| hex::encode(h))
                .collect::<Vec<_>>()
                .join(",")
        );
        let record = I12
            .lines()
            .find(|line| {
                line.contains("\"op\":\"csd2_sections\"")
                    && line.contains(&format!("\"chain\":\"{chain}\",\"height\":{height}}}"))
            })
            .unwrap_or_else(|| panic!("no section record for {chain} at {height}"));
        let payloads = digest::section_payloads(&state).expect("payloads");
        let computed = digest::csd2(&state).expect("a digest");
        let mut at = record.find("\"sections\"").expect("sections");
        for (index, name) in SECTION_NAMES.iter().enumerate() {
            let (hash, after_hash) = string_after(record, at, "hash");
            let (listed, after_name) = string_after(record, after_hash, "name");
            let (length, after_length) = number_after(record, after_name, "payload_length");
            at = after_length;
            assert_eq!(listed, *name);
            assert_eq!(
                payloads[index].len() as u64,
                length,
                "{chain} at {height}: length of {name}"
            );
            assert_eq!(
                hex::encode(&computed.section_hashes[index]),
                hash,
                "{chain} at {height}: hash of {name}"
            );
        }
        let (expected, _) = string_after(record, 0, "height_digest");
        assert_eq!(
            hex::encode(&computed.height_digest),
            expected,
            "{chain} at {height}: height digest"
        );
        height_digests.insert((chain.clone(), *height), expected.to_string());
        checked += 1;
    }
    assert_eq!(
        checked, 41,
        "the specification's section records of class I12"
    );

    // The chain digests: folded from the heights' digests of the longest replay of each chain.
    for chain in ["tour", "donations", "devnet-53", "gaps"] {
        let record = I12
            .lines()
            .filter(|line| {
                line.contains("\"op\":\"chain_replay\"")
                    && line.contains(&format!("\"chain\":\"{chain}\""))
            })
            .max_by_key(|line| line.len())
            .expect("a replay record");
        let mut running = [0u8; 32];
        let mut at = 0;
        let mut steps = 0;
        while let Some(found) = record[at..].find("\"csd2_chain_digest\":\"") {
            at += found;
            let (chain_digest, after) = string_after(record, at, "csd2_chain_digest");
            let (height_digest, after) = string_after(record, after, "csd2_height_digest");
            let (height, after) = number_after(record, after, "height");
            running = digest::chain_digest(&running, &hex32(height_digest));
            assert_eq!(hex::encode(&running), chain_digest, "{chain} at {height}");
            if let Some(from_state) =
                height_digests.get(&(chain.to_string(), u32::try_from(height).expect("height")))
            {
                assert_eq!(
                    from_state, height_digest,
                    "{chain} at {height}: the state's digest"
                );
            }
            at = after;
            steps += 1;
        }
        assert!(steps >= 1, "{chain}");
    }
}

#[test]
fn the_supply_counters_of_the_replay_records_are_those_of_the_states() {
    let keys = keys_by_id();
    let mut compared = 0;
    for Dumped {
        chain,
        height,
        lines,
        ..
    } in dumped_states()
        .into_iter()
        .filter(|d| !d.chain.starts_with("synthetic"))
    {
        let state = build(&keys, &lines).into_state();
        let root = state.ledger().supply().get(&AssetId::ROOT).expect("ROOT");
        let rootc = root.root.expect("subtotals");
        for record in I12.lines().filter(|line| {
            line.contains("\"op\":\"chain_replay\"")
                && line.contains(&format!("\"chain\":\"{chain}\""))
        }) {
            let marker = format!("\"height\":{height},\"supply\":{{");
            let Some(found) = record.find(&marker) else {
                continue;
            };
            let view = &record[found + marker.len()..];
            let view = &view[..view.find('}').expect("end of supply")];
            for (field, value) in [
                ("block_rewards", rootc.block_rewards),
                ("burned", root.burned),
                ("burned_fees", rootc.burned_fees),
                ("donations", rootc.donations),
                ("hosted", root.hosted),
                ("issued", root.issued),
                ("migrated_out", root.migrated_out),
            ] {
                let (text, _) = string_after(view, 0, field);
                assert_eq!(
                    text,
                    value.units().to_string(),
                    "{chain} at {height}: {field}"
                );
            }
            compared += 1;
        }
    }
    assert!(compared > 40, "{compared}");
}

/// States the chains of the vectors never reach (several assets, every optional field, shared
/// multisig members, resigned validators), made by the model's own test generator
/// (`make-csd2-states.py`) with the model's CSD-2 as the expectation.
#[test]
fn synthetic_model_states_give_the_models_digest() {
    let keys = keys_by_id();
    let mut compared = 0;
    let mut extra_assets = 0;
    for dumped in dumped_states()
        .iter()
        .filter(|d| d.chain.starts_with("synthetic"))
    {
        let state = build(&keys, &dumped.lines).into_state();
        let payloads = digest::section_payloads(&state).expect("payloads");
        let computed = digest::csd2(&state).expect("a digest");
        assert_eq!(
            dumped.expect[0],
            computed
                .section_hashes
                .iter()
                .map(|h| hex::encode(h))
                .collect::<Vec<_>>()
                .join(","),
            "{}: section hashes",
            dumped.chain
        );
        assert_eq!(
            dumped.expect[1],
            hex::encode(&computed.height_digest),
            "{}: height digest",
            dumped.chain
        );
        assert_eq!(
            dumped.expect[2],
            payloads
                .iter()
                .map(|p| p.len().to_string())
                .collect::<Vec<_>>()
                .join(","),
            "{}: lengths",
            dumped.chain
        );
        extra_assets += usize::from(state.ledger().supply().iter().count() > 1);
        compared += 1;
    }
    assert_eq!(compared, 40);
    assert!(
        extra_assets >= 30,
        "the synthetic states carry a second asset"
    );
}
