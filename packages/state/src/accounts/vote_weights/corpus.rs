//! The weights against the reference model's corpus (`tests/data/vote_weights.txt`, made by
//! `gen_vote_weights.py` from `tools/idref`) and against a from-scratch computation after random
//! sequences of changes and reverts (P-ID7 for the accounts' part; the round boundaries and the
//! ledger's undo are the integrator's).

use super::*;

const CORPUS: &str = include_str!("../../../tests/data/vote_weights.txt");

/// Cases of the random sequences; a size that depends on no gate.
const SEQUENCES: usize = 2_000;

fn rules() -> VoteWeightRules {
    VoteWeightRules {
        supply_threshold_basis_points: 500,
    }
}

fn units(shares: &[Amount]) -> Vec<u128> {
    shares.iter().map(|share| share.units()).collect()
}

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|part| part.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("a corpus line without {key}: {line}"))
}

fn parse_vote(text: &str, universe: &[Name]) -> Option<Vec<VoteEntry>> {
    if text == "-" {
        return None;
    }
    Some(
        text.split(',')
            .map(|entry| {
                let (index, basis_points) = entry.split_once('=').unwrap();
                VoteEntry {
                    validator: universe[index.parse::<usize>().unwrap()].clone(),
                    basis_points: basis_points.parse().unwrap(),
                }
            })
            .collect(),
    )
}

#[test]
fn the_weights_equal_the_reference_models_on_every_case() {
    let mut universe: Vec<Name> = Vec::new();
    let mut cases = 0usize;
    let mut with_big_voter = 0usize;
    for line in CORPUS.lines().filter(|line| !line.starts_with('#')) {
        if let Some(names) = line.strip_prefix("universe ") {
            universe = names.split(' ').map(|n| Name::new(n).unwrap()).collect();
            continue;
        }
        cases += 1;
        let statuses: Vec<u8> = field(line, "status")
            .bytes()
            .map(|digit| digit - b'0')
            .collect();
        let issued: u128 = field(line, "issued").parse().unwrap();
        let burned: u128 = field(line, "burned").parse().unwrap();
        let supply = Amount::new(issued - burned);
        let is_validator = |address: &Address| {
            let byte = address.as_bytes()[0];
            let index = usize::from(byte).wrapping_sub(1);
            statuses.get(index).is_some_and(|status| *status != 2)
        };

        let mut accounts = Vec::new();
        let voters = field(line, "voters");
        if voters != "-" {
            for voter in voters.split(';') {
                let mut parts = voter.splitn(3, ':');
                let byte = u8::from_str_radix(parts.next().unwrap(), 16).unwrap();
                let balance: u128 = parts.next().unwrap().parse().unwrap();
                let vote = parse_vote(parts.next().unwrap(), &universe);
                let mut account = Account::empty(address(byte));
                account.credit(AssetId::ROOT, Amount::new(balance)).unwrap();
                account.set_vote(vote);
                accounts.push(account);
            }
        }

        let mut expected: BTreeMap<Name, Amount> = BTreeMap::new();
        let weights = field(line, "weights");
        if weights != "-" {
            for part in weights.split(',') {
                let (index, weight) = part.split_once(':').unwrap();
                expected.insert(
                    universe[index.parse::<usize>().unwrap()].clone(),
                    Amount::new(weight.parse().unwrap()),
                );
            }
        }

        // The pure function.
        let pure = weights_from_accounts(accounts.iter(), is_validator, supply, &rules()).unwrap();
        assert_eq!(pure, expected, "pure weights: {line}");

        // The incremental weights, built one account at a time, then read at the snapshot.
        let mut incremental = VoteWeights::new();
        for account in &accounts {
            incremental.account_changed(None, Some(account)).unwrap();
        }
        let snapshot = incremental
            .at_snapshot_with(
                supply,
                &rules(),
                |a| accounts.iter().find(|x| x.address() == a),
                is_validator,
                (1..=statuses.len()).map(|byte| address(u8::try_from(byte).unwrap())),
            )
            .unwrap();
        assert_eq!(snapshot, expected, "incremental weights: {line}");
        if !incremental
            .voters_above(supply_threshold(supply, 500).unwrap())
            .is_empty()
        {
            with_big_voter += 1;
        }

        // The split of the first voter that votes.
        let shares = line.split_once(" shares=").unwrap().1;
        if shares != "-" {
            let (head, tail) = shares.split_once(" -> ").unwrap();
            let (balance, bps) = head.split_once(':').unwrap();
            let entries: Vec<VoteEntry> = bps
                .split(',')
                .map(|bp| VoteEntry {
                    validator: universe[0].clone(),
                    basis_points: bp.parse().unwrap(),
                })
                .collect();
            let got = split_shares(Amount::new(balance.parse().unwrap()), &entries).unwrap();
            let want: Vec<u128> = tail.split(',').map(|s| s.parse().unwrap()).collect();
            assert_eq!(units(&got), want, "split: {line}");
        }
    }
    assert!(cases >= 300, "{cases} cases");
    assert!(
        with_big_voter >= 20,
        "{with_big_voter} cases with a voter above the threshold"
    );
}

/// A small seeded generator: splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn universe() -> Vec<Name> {
    (0..60u8)
        .map(|i| Name::from_bytes(&[b'a' + i / 26, b'a' + i % 26]).unwrap())
        .collect()
}

/// A whole vote on `count` validators: basis points that sum to 10,000.
fn random_vote(rng: &mut Rng, universe: &[Name]) -> Vec<VoteEntry> {
    let count = [1usize, 2, 3, 7, 20, 53][rng.below(6) as usize];
    let mut picked: Vec<usize> = Vec::new();
    while picked.len() < count {
        let index = rng.below(universe.len() as u64) as usize;
        if !picked.contains(&index) {
            picked.push(index);
        }
    }
    picked.sort_unstable();
    let mut left = 10_000u32;
    let mut entries = Vec::new();
    for (position, index) in picked.iter().enumerate() {
        let remaining = (count - position) as u32;
        let basis_points = if remaining == 1 {
            left
        } else {
            1 + u32::try_from(rng.below(u64::from(left - remaining + 1))).unwrap()
        };
        left -= basis_points;
        entries.push(VoteEntry {
            validator: universe[*index].clone(),
            basis_points: u16::try_from(basis_points).unwrap(),
        });
    }
    entries
}

fn random_balance(rng: &mut Rng, supply: u128) -> u128 {
    let threshold = supply / 20;
    match rng.below(5) {
        0 => 0,
        1 => u128::from(rng.below(1_000)),
        2 => threshold - 1 + u128::from(rng.below(4)),
        3 => u128::from(rng.below(u64::MAX)) % (supply / 8),
        _ => u128::from(rng.below(10_000)) * (supply / 10_000),
    }
}

/// Random changes to a set of accounts (a credit or a debit, a new vote, a withdrawal, a removal),
/// each followed at random by a revert to the images of a checkpoint, as an undo does: after every
/// step the incremental weights equal a rebuild, and at every checkpoint the snapshot equals the
/// pure function of the accounts.
#[test]
fn the_incremental_weights_equal_a_rebuild_after_random_changes_and_reverts() {
    let universe = universe();
    let supply = 10u128.pow(20);
    let mut steps_run = 0usize;
    for sequence in 0..SEQUENCES {
        let mut rng = Rng(0x1d00 + sequence as u64);
        let mut accounts: BTreeMap<Address, Account> = BTreeMap::new();
        let mut weights = VoteWeights::new();
        let mut checkpoint: Option<(BTreeMap<Address, Account>, VoteWeights)> = None;
        for _ in 0..24 {
            steps_run += 1;
            match rng.below(10) {
                // a revert to the checkpoint: every changed account goes back by the same hook
                0 if checkpoint.is_some() => {
                    let (images, saved) = checkpoint.take().unwrap();
                    let touched: BTreeSet<Address> =
                        accounts.keys().chain(images.keys()).copied().collect();
                    for address in touched {
                        let now = accounts.get(&address).cloned();
                        let back = images.get(&address).cloned();
                        weights
                            .account_changed(now.as_ref(), back.as_ref())
                            .unwrap();
                    }
                    accounts = images;
                    assert_eq!(weights, saved, "a revert restores the weights exactly");
                }
                1 => checkpoint = Some((accounts.clone(), weights.clone())),
                _ => {
                    let byte = 1 + u8::try_from(rng.below(12)).unwrap();
                    let key = address(byte);
                    let before = accounts.get(&key).cloned();
                    let mut after = before.clone().unwrap_or_else(|| Account::empty(key));
                    match rng.below(6) {
                        0 | 1 => {
                            let amount = Amount::new(random_balance(&mut rng, supply));
                            after.credit(AssetId::ROOT, amount).unwrap();
                        }
                        2 => {
                            let have = after.balance(AssetId::ROOT).units();
                            let take = have / 2;
                            after.debit(AssetId::ROOT, Amount::new(take)).unwrap();
                        }
                        // a validator account never gets a vote in the rules; the hook still
                        // gives it no weight when a stored state says otherwise
                        3 | 4 => after.set_vote(Some(random_vote(&mut rng, &universe))),
                        _ => after.set_vote(None),
                    }
                    let after = after.exists().then_some(after);
                    weights
                        .account_changed(before.as_ref(), after.as_ref())
                        .unwrap();
                    match after {
                        Some(account) => {
                            accounts.insert(key, account);
                        }
                        None => {
                            accounts.remove(&key);
                        }
                    }
                }
            }
            weights.check(accounts.values()).unwrap();
        }
        let supply_now = Amount::new(supply);
        // The validator standing is read only here, at the snapshot: two different sets of
        // validator accounts over the same weights.
        for _ in 0..2 {
            let validator_accounts: Vec<u8> = (1..=12u8).filter(|_| rng.below(4) == 0).collect();
            let is_validator =
                |address: &Address| validator_accounts.contains(&address.as_bytes()[0]);
            let snapshot = weights
                .at_snapshot_with(
                    supply_now,
                    &rules(),
                    |a| accounts.get(a),
                    is_validator,
                    validator_accounts.iter().map(|byte| address(*byte)),
                )
                .unwrap();
            let pure = weights_from_accounts(accounts.values(), is_validator, supply_now, &rules())
                .unwrap();
            assert_eq!(snapshot, pure, "sequence {sequence}");
        }
    }
    assert!(steps_run >= SEQUENCES * 24);
}

/// The `vote_split` records of the specification vectors (class I08): the shares the reference
/// made for a balance and a list of basis points. The `vote_weights` records of the same class
/// need a chain and run with the vote runner of the gate.
const VECTORS: &str = include_str!("../../../../../vectors/id/I08.jsonl");

/// The text between `"key":` and the end of its value, for a value that is a string or an array
/// of strings or numbers (the shapes of these records).
fn json_list(record: &str, key: &str) -> Vec<String> {
    let marker = format!("\"{key}\":");
    let start = record.find(&marker).unwrap() + marker.len();
    let rest = &record[start..];
    let end = if rest.starts_with('[') {
        rest.find(']').unwrap() + 1
    } else {
        rest[1..].find('"').unwrap() + 2
    };
    rest[..end]
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(|item| item.trim_matches('"').to_string())
        .collect()
}

#[test]
fn the_split_equals_the_specification_vectors() {
    let mut checked = 0usize;
    for record in VECTORS
        .lines()
        .filter(|line| line.contains("\"op\":\"vote_split\""))
    {
        let balance: u128 = json_list(record, "balance")[0].parse().unwrap();
        let entries: Vec<VoteEntry> = json_list(record, "basis_points")
            .iter()
            .map(|bp| VoteEntry {
                validator: Name::new("a").unwrap(),
                basis_points: bp.parse().unwrap(),
            })
            .collect();
        let want: Vec<u128> = json_list(record, "shares")
            .iter()
            .map(|share| share.parse().unwrap())
            .collect();
        let got = split_shares(Amount::new(balance), &entries).unwrap();
        assert_eq!(units(&got), want, "{}", &record[..record.len().min(160)]);
        checked += 1;
    }
    assert!(checked >= 20, "{checked} vote_split records");
}
