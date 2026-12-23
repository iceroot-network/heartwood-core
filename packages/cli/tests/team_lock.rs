//! `genesis team-lock`: the schedule equals the Python reference's for the stored cases (several
//! genesis dates and block times, the month-length and slot-rounding edges and the refusals on
//! plain values), a sweep of dates keeps the schedule's invariants, the verifier accepts what the
//! builder writes and refuses what a builder with other inputs or another profile writes, and the
//! command's flags and files behave. Drafts use disposable addresses and no keys.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::Parser;
use heartwood_cli::genesis::team_lock::{
    DECIMALS, Inputs, Profile, Refusal, STATUS, TeamLockCommand, TeamLockError, build, run, verify,
};
use heartwood_crypto::genesis::distribution::Pool;
use heartwood_crypto::managers::epoch_seconds;
use serde_json::Value;

const EPOCH: &str = "2026-12-01T00:00:00Z";

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: TeamLockCommand,
}

fn cases() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/team-lock-cases.json");
    let text = fs::read_to_string(path).expect("the stored cases");
    let file: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(file["format"], "heartwood-team-lock-cases/1");
    file["cases"].as_array().expect("a list").clone()
}

fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().expect("a string")
}

fn inputs(epoch: &str, genesis_date: &str, block_time: u64) -> Inputs {
    Inputs {
        epoch: epoch.into(),
        genesis_date: genesis_date.into(),
        block_time,
    }
}

fn case_inputs(case: &Value) -> Inputs {
    inputs(
        text(case, "epoch"),
        text(case, "genesisDate"),
        case["blockTime"].as_u64().expect("a number"),
    )
}

fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-team-lock")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a directory");
    dir
}

fn differences(result: Result<(), TeamLockError>) -> Vec<String> {
    match result {
        Err(TeamLockError::Differs { differences, .. }) => differences,
        other => panic!("expected a refusal with differences, got {other:?}"),
    }
}

#[test]
fn the_schedule_equals_the_reference_for_every_stored_case() {
    let cases = cases();
    assert_eq!(
        cases.len(),
        24,
        "the stored case file lost or gained a case"
    );
    let (mut built, mut refused) = (0, 0);
    for case in &cases {
        let note = text(case, "note");
        let result = build(&case_inputs(case), &Profile::DRAFT);
        match (case["refused"].as_str(), result) {
            (Some(code), Err(TeamLockError::Refused { code: got, .. })) => {
                assert_eq!(got.code(), code, "{note}");
                refused += 1;
            }
            (None, Ok(schedule)) => {
                // The file the command writes holds the reference's tranches, field by field.
                let written: Value = serde_json::from_str(&schedule.to_json()).expect("JSON");
                assert_eq!(written["tranches"], case["tranches"], "{note}");
                for key in ["epoch", "genesisDate", "blockTime"] {
                    assert_eq!(written[key], case[key], "{note}: {key}");
                }
                assert_eq!(written["total"], "18000000000000000000000000", "{note}");
                assert_eq!(schedule.tranches.len(), 16, "{note}");
                built += 1;
            }
            (reference, ours) => {
                panic!("{note}: the reference says {reference:?}, we say {ours:?}")
            }
        }
    }
    assert_eq!(
        (built, refused),
        (15, 9),
        "{built} schedules, {refused} refusals"
    );
}

#[test]
fn a_sweep_of_genesis_dates_keeps_the_schedule_s_invariants() {
    let epoch = "2026-01-01T00:00:00Z";
    let epoch_unix = i64::from(epoch_seconds(epoch).expect("a date"));
    let mut checked = 0;
    for year in 2026..=2029_u32 {
        for month in 1..=12_u32 {
            for day in [1_u32, 15, 28, 29, 30, 31] {
                for clock in ["00:00:00", "13:37:59", "23:59:59"] {
                    let genesis = format!("{year:04}-{month:02}-{day:02}T{clock}Z");
                    if epoch_seconds(&genesis).is_none() {
                        continue;
                    }
                    for block_time in [1_u64, 7, 8, 60, 3_600] {
                        let schedule = build(&inputs(epoch, &genesis, block_time), &Profile::DRAFT)
                            .expect("a schedule");
                        check_one(&genesis, epoch_unix, block_time, &schedule.tranches);
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 3_000, "{checked}");
}

fn check_one(
    genesis: &str,
    epoch_unix: i64,
    block_time: u64,
    tranches: &[heartwood_cli::genesis::team_lock::Tranche],
) {
    let number = |from: usize, to: usize| -> i64 {
        genesis
            .get(from..to)
            .and_then(|s| s.parse().ok())
            .expect("digits")
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let mut previous = 0;
    for tranche in tranches {
        // The month: three months per tranche after the genesis month, the year carried.
        let index = year * 12 + month - 1 + 3 * i64::from(tranche.index);
        let (want_year, want_month) = (index / 12, index % 12 + 1);
        let leap = (want_year % 4 == 0 && want_year % 100 != 0) || want_year % 400 == 0;
        let last = match want_month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let want_date = format!("{want_year:04}-{want_month:02}-{:02}", day.min(last));
        assert!(
            tranche.unlock_time.starts_with(&want_date),
            "{genesis}: {tranche:?}"
        );
        assert_eq!(
            &tranche.unlock_time[10..],
            &genesis[10..],
            "{genesis}: the clock is kept"
        );
        // The slot: the first whose start is not before the instant.
        let waited = u64::try_from(tranche.unlock_unix - epoch_unix).expect("after the epoch");
        let start = u64::from(tranche.unlock_slot) * block_time;
        assert!(
            start >= waited && start - waited < block_time,
            "{genesis}: {tranche:?}"
        );
        assert!(
            tranche.unlock_slot > previous || tranche.index == 1,
            "{genesis}: rises"
        );
        previous = tranche.unlock_slot;
        assert_eq!(tranche.amount, Profile::DRAFT.tranche_amount);
    }
}

#[test]
fn sixteen_tranches_of_1_125_000_root_make_18_000_000() {
    let schedule = build(&inputs(EPOCH, EPOCH, 8), &Profile::DRAFT).expect("a schedule");
    let root = 10_u128.pow(18);
    assert_eq!(schedule.tranches.len(), 16);
    assert!(
        schedule
            .tranches
            .iter()
            .all(|t| t.amount == 1_125_000 * root)
    );
    assert_eq!(schedule.total, 18_000_000 * root);
    assert_eq!(schedule.status, "DRAFT: not approved for a public network");
    let first = schedule.tranches.first().expect("a tranche");
    assert_eq!(
        (first.unlock_time.as_str(), first.unlock_slot),
        ("2027-03-01T00:00:00Z", 972_000)
    );
    let last = schedule.tranches.last().expect("a tranche");
    assert_eq!(last.unlock_time, "2030-12-01T00:00:00Z");
}

#[test]
fn the_verifier_accepts_what_the_builder_writes() {
    for case in cases().iter().filter(|c| c.get("refused").is_none()) {
        let given = case_inputs(case);
        let written = build(&given, &Profile::DRAFT)
            .expect("a schedule")
            .to_json();
        verify(Path::new("schedule.json"), &written, &given)
            .unwrap_or_else(|e| panic!("{}: {e}", text(case, "note")));
    }
}

#[test]
fn the_verifier_refuses_a_schedule_built_from_other_inputs() {
    let given = inputs(EPOCH, EPOCH, 8);
    let other = |epoch: &str, genesis: &str, block_time| {
        build(&inputs(epoch, genesis, block_time), &Profile::DRAFT)
            .expect("a schedule")
            .to_json()
    };
    let path = Path::new("schedule.json");
    // A later genesis date shifts every unlock time and slot.
    let shifted = differences(verify(
        path,
        &other(EPOCH, "2026-12-01T00:00:01Z", 8),
        &given,
    ));
    assert!(
        shifted.iter().any(|d| d.starts_with("genesisDate: found")),
        "{shifted:?}"
    );
    assert!(
        shifted
            .iter()
            .any(|d| d.starts_with("tranche 1: unlockSlot found 972001")),
        "{shifted:?}"
    );
    // Another block time changes the slots.
    let slots = differences(verify(path, &other(EPOCH, EPOCH, 7), &given));
    assert!(
        slots.iter().any(|d| d.starts_with("blockTime: found 7")),
        "{slots:?}"
    );
    assert!(
        slots
            .iter()
            .any(|d| d.starts_with("tranche 16: unlockSlot")),
        "{slots:?}"
    );
    // Another epoch.
    let epoch = differences(verify(
        path,
        &other("2026-11-01T00:00:00Z", EPOCH, 8),
        &given,
    ));
    assert!(
        epoch.iter().any(|d| d.starts_with("epoch: found")),
        "{epoch:?}"
    );
}

#[test]
fn the_verifier_refuses_a_schedule_built_from_another_profile() {
    let given = inputs(EPOCH, EPOCH, 8);
    let path = Path::new("schedule.json");
    let from = |profile: Profile| build(&given, &profile).expect("a schedule").to_json();
    let draft = Profile::DRAFT;

    let amount = Profile {
        tranche_amount: draft.tranche_amount + 1,
        ..draft
    };
    let found = differences(verify(path, &from(amount), &given));
    assert!(
        found
            .iter()
            .any(|d| d.starts_with("tranche 1: amount found")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|d| d.starts_with("total: found")),
        "{found:?}"
    );

    let missing = Profile {
        tranches: 15,
        ..draft
    };
    let found = differences(verify(path, &from(missing), &given));
    assert!(
        found.contains(&"tranches: 15 listed, expected 16".to_owned()),
        "{found:?}"
    );
    assert!(
        found.iter().any(|d| d.starts_with("total: found")),
        "{found:?}"
    );

    let spacing = Profile {
        interval_months: 4,
        ..draft
    };
    let found = differences(verify(path, &from(spacing), &given));
    assert!(
        found
            .iter()
            .any(|d| d.starts_with("tranche 2: unlockTime found")),
        "{found:?}"
    );

    let start = Profile {
        first_months: 4,
        ..draft
    };
    let found = differences(verify(path, &from(start), &given));
    assert!(
        found
            .iter()
            .any(|d| d.starts_with("tranche 1: unlockSlot found")),
        "{found:?}"
    );

    let more = Profile {
        tranches: 17,
        ..draft
    };
    let found = differences(verify(path, &from(more), &given));
    assert!(
        found.contains(&"tranches: 17 listed, expected 16".to_owned()),
        "{found:?}"
    );
}

#[test]
fn the_verifier_checks_the_inputs_it_is_given_not_the_file_s() {
    let written = build(&inputs(EPOCH, EPOCH, 8), &Profile::DRAFT)
        .expect("a schedule")
        .to_json();
    let wrong_genesis = inputs(EPOCH, "2027-01-01T00:00:00Z", 8);
    assert!(differences(verify(Path::new("s.json"), &written, &wrong_genesis)).len() > 16);
    // Inputs that give no schedule are refused before the file is compared.
    for (given, code) in [
        (inputs(EPOCH, EPOCH, 0), Refusal::BadBlockTime),
        (
            inputs(EPOCH, "2026-11-30T23:59:59Z", 8),
            Refusal::GenesisBeforeEpoch,
        ),
        (inputs("2026-12-01", EPOCH, 8), Refusal::BadTime),
    ] {
        match verify(Path::new("s.json"), &written, &given) {
            Err(TeamLockError::Refused { code: got, .. }) => assert_eq!(got, code),
            other => panic!("{other:?}"),
        }
    }
}

fn parse(args: &[&str]) -> TeamLockCommand {
    let mut argv = vec!["team-lock"];
    argv.extend_from_slice(args);
    Cli::try_parse_from(argv).expect("flags").command
}

#[test]
fn build_writes_a_public_file_that_verify_accepts() {
    let dir = scratch("build-verify");
    let out = dir.join("team-lock.json");
    let out_text = out.to_str().expect("a path");
    let said = run(&parse(&["build", "--epoch", EPOCH, "--out", out_text])).expect("written");
    assert!(
        said.contains("Wrote 16 tranches") && said.contains(STATUS),
        "{said}"
    );
    assert_eq!(
        fs::metadata(&out).expect("a file").permissions().mode() & 0o777,
        0o644
    );
    let file = fs::read_to_string(&out).expect("text");
    assert!(file.contains("\"status\": \"DRAFT: not approved for a public network\""));
    // The file is the builder's text for the default block time and a genesis date equal to the epoch.
    let want = build(&inputs(EPOCH, EPOCH, 8), &Profile::DRAFT)
        .expect("a schedule")
        .to_json();
    assert_eq!(file, want);

    let said = run(&parse(&["verify", out_text, "--epoch", EPOCH])).expect("equal");
    assert!(said.contains("equals the schedule recomputed"), "{said}");
    // The same file for a different genesis date, block time or epoch is not the schedule.
    for flags in [
        vec!["--epoch", EPOCH, "--genesis-date", "2026-12-02T00:00:00Z"],
        vec!["--epoch", EPOCH, "--block-time", "9"],
        vec!["--epoch", "2026-11-01T00:00:00Z", "--genesis-date", EPOCH],
    ] {
        let mut args = vec!["verify", out_text];
        args.extend(flags);
        assert!(
            matches!(run(&parse(&args)), Err(TeamLockError::Differs { .. })),
            "{args:?}"
        );
    }
}

#[test]
fn a_file_that_exists_is_not_replaced_and_a_missing_file_is_named() {
    let dir = scratch("files");
    let out = dir.join("team-lock.json");
    let out_text = out.to_str().expect("a path");
    fs::write(&out, "kept").expect("a file");
    let result = run(&parse(&["build", "--epoch", EPOCH, "--out", out_text]));
    assert!(
        matches!(result, Err(TeamLockError::Io { .. })),
        "{result:?}"
    );
    assert_eq!(fs::read_to_string(&out).expect("text"), "kept");

    let missing = dir.join("absent.json");
    let result = run(&parse(&[
        "verify",
        missing.to_str().expect("a path"),
        "--epoch",
        EPOCH,
    ]));
    match result {
        Err(TeamLockError::Io { path, .. }) => assert_eq!(path, missing),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_command_refuses_inputs_that_give_no_schedule_and_writes_nothing() {
    let dir = scratch("refused");
    let out = dir.join("team-lock.json");
    let out_text = out.to_str().expect("a path");
    for (flags, code) in [
        (
            vec!["--epoch", EPOCH, "--block-time", "3601"],
            Refusal::BadBlockTime,
        ),
        (
            vec!["--epoch", EPOCH, "--genesis-date", "2026-11-30T23:59:59Z"],
            Refusal::GenesisBeforeEpoch,
        ),
        (vec!["--epoch", "2027-02-29T00:00:00Z"], Refusal::BadTime),
    ] {
        let mut args = vec!["build", "--out", out_text];
        args.extend(flags);
        match run(&parse(&args)) {
            Err(TeamLockError::Refused { code: got, .. }) => assert_eq!(got, code, "{args:?}"),
            other => panic!("{args:?}: {other:?}"),
        }
        assert!(!out.exists(), "{args:?}");
    }
}

/// The liquid part of the team pool, in whole ROOT: what the pool holds beyond the locked tranches.
/// DRAFT, with the profile: not approved for a public network.
const TEAM_LIQUID_ROOT: u128 = 2_000_000;

#[test]
fn the_locked_tranches_and_the_liquid_part_equal_the_team_pool() {
    let one = 10_u128.pow(DECIMALS);
    let locked = u128::from(Profile::DRAFT.tranches) * Profile::DRAFT.tranche_amount;
    assert_eq!(locked, 18_000_000 * one, "the draft locks 18,000,000 ROOT");
    assert_eq!(
        locked + TEAM_LIQUID_ROOT * one,
        Pool::Team.whole_root() * one,
        "locked plus liquid is the team pool's allocation"
    );
    let built = build(&inputs(EPOCH, EPOCH, 8), &Profile::DRAFT).expect("a schedule");
    assert_eq!(
        built.total, locked,
        "the schedule's total is the locked part"
    );
}

#[test]
fn tranches_that_sum_beyond_a_u128_are_refused() {
    // Not reachable with the draft figures: a profile of other figures, two tranches of the largest
    // amount, on plain values.
    let profile = Profile {
        tranches: 2,
        tranche_amount: u128::MAX,
        ..Profile::DRAFT
    };
    match build(&inputs(EPOCH, EPOCH, 8), &profile) {
        Err(TeamLockError::Refused { code, .. }) => {
            assert_eq!(code, Refusal::AmountOverflow);
            assert_eq!(code.code(), "amount_overflow");
        }
        other => panic!("expected amount_overflow, got {other:?}"),
    }
}

#[test]
fn draft_matches_the_sdk_and_requires_the_exact_schedule() {
    use heartwood_crypto::assets::EscrowId;
    use heartwood_crypto::transactions::transaction_id;
    use heartwood_primitives::hex;
    use std::collections::BTreeSet;

    let dir = scratch("draft");
    let schedule = dir.join("schedule.json");
    let out = dir.join("unsigned.json");
    let sender = "12".repeat(32);
    let recipient = "cd".repeat(32);
    let cmd = parse(&[
        "draft",
        schedule.to_str().unwrap(),
        "--epoch",
        EPOCH,
        "--sender",
        &sender,
        "--recipient",
        &recipient,
        "--nonce",
        "2",
        "--fee",
        "20000000000000000000",
        "--out",
        out.to_str().unwrap(),
    ]);
    let expected = build(&inputs(EPOCH, EPOCH, 8), &Profile::DRAFT).unwrap();
    for field in ["amount", "unlockSlot", "index"] {
        let mut changed: Value = serde_json::from_str(&expected.to_json()).unwrap();
        changed["tranches"][7][field] = serde_json::json!(1);
        fs::write(&schedule, changed.to_string()).unwrap();
        assert!(matches!(run(&cmd), Err(TeamLockError::Differs { .. })));
        assert!(!out.exists());
    }
    let repeated = expected
        .to_json()
        .replacen("\"index\": 1,", "\"index\": 7, \"index\": 1,", 1);
    fs::write(&schedule, repeated).unwrap();
    assert!(matches!(run(&cmd), Err(TeamLockError::Differs { .. })));
    assert!(!out.exists());
    fs::write(&schedule, expected.to_json()).unwrap();
    run(&cmd).unwrap();
    let bytes = fs::read(&out).unwrap();
    let draft: Value = serde_json::from_slice(&bytes).unwrap();
    let unsigned = hex::decode(draft["unsigned"].as_str().unwrap()).unwrap();
    let id = transaction_id(&unsigned);
    // Rebuilt with the SDK's time_lock_transfer and the exact fee, without signing.
    assert_eq!(
        id.to_hex(),
        "7079a69452f66a68db68171ee1c93eca8b4a6bb9d546d22a85e4dda3bb29ddc8"
    );
    assert_eq!(draft["transactionId"], id.to_hex());
    assert_eq!(draft["sender"], sender);
    assert_eq!(draft["recipient"], recipient);
    assert_eq!(draft["total"], expected.total.to_string());
    assert_eq!(draft["asset"], "00".repeat(32));
    let rows = draft["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 16);
    let mut ids = BTreeSet::new();
    for ((i, row), tranche) in (0u16..).zip(rows).zip(expected.tranches) {
        assert_eq!(row["index"], tranche.index);
        assert_eq!(row["amount"], tranche.amount.to_string());
        assert_eq!(row["unlockSlot"], tranche.unlock_slot);
        let escrow = EscrowId::time_lock(&id, i);
        assert_eq!(row["escrowId"], escrow.to_hex());
        assert!(ids.insert(escrow));
    }
    assert!(run(&cmd).is_err());
    assert_eq!(bytes, fs::read(&out).unwrap());
}
