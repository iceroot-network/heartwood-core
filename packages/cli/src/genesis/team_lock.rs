//! `heartwood genesis team-lock`: the schedule of the team allocation's lock and the check of a
//! published one.
//!
//! The genesis block holds no lock: the team places it in ordinary signed transactions in the first
//! blocks after genesis (`genesis.md`). This command computes what those transactions must say, as a
//! pure function of three inputs and the constants of [`Profile`]:
//!
//! - the network **epoch** (`YYYY-MM-DDTHH:MM:SSZ`, `config.md`): slot 0 starts there;
//! - the **genesis date** the quarters count from, in the same form and not before the epoch (the
//!   genesis block is in slot 0, so on a launched network it is the epoch; it defaults to it);
//! - the **block time**, 1 to 3,600 seconds (8).
//!
//! Tranche `k` (1 to 16) unlocks at the genesis date plus `first + (k - 1) * interval` calendar months
//! (3 and 3 in the draft profile). The day of the month and the time of day are the genesis date's;
//! when the target month is shorter, the last day of that month is used, and every instant is counted
//! from the genesis date, never from the previous instant. Its unlock slot is the first slot that
//! starts at or after that instant, so a tranche is never claimable early; the slot and the timestamp
//! of its first second must fit a `u32`.
//!
//! The specification is silent on all of this (month arithmetic, rounding, the file), so the rules are
//! provisional; `tools/idref/idref/teamlock.py` is the second reading and `tests/team_lock.rs` compares
//! the two. The drafts of the time-locked transfers that carry the schedule are not built: the
//! transaction type is not in the specification yet.
//!
//! [`run`] is the command's entry; the command tree of `heartwood-core` holds the `genesis` group
//! that parses [`TeamLockCommand`] and calls it.
//!
//! The schedule file is JSON (`heartwood-team-lock/1`), public data with no secret in it. `verify`
//! takes the three inputs from its own command line, never from the file, recomputes the schedule
//! and reports every difference.

mod profile;

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use heartwood_crypto::managers::epoch_seconds;
use heartwood_kernel::timestamp::UtcDateTime;
use serde_json::Value;
use thiserror::Error;

pub use self::profile::{DECIMALS, Profile, STATUS};

/// The `format` of a schedule file.
pub const FORMAT: &str = "heartwood-team-lock/1";

/// The block time of `config.md` when none is given.
pub const DEFAULT_BLOCK_TIME: u64 = 8;

/// A `team-lock` command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum TeamLockCommand {
    /// Write the 16-tranche schedule for an epoch, a genesis date and a block time.
    Build(BuildArgs),
    /// Recompute a published schedule from its inputs and report every difference.
    Verify(VerifyArgs),
}

/// The flags of `team-lock build`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct BuildArgs {
    /// The network epoch, such as `2026-12-01T00:00:00Z`.
    #[arg(long)]
    pub epoch: String,
    /// The instant the quarters count from; the epoch when absent.
    #[arg(long = "genesis-date")]
    pub genesis_date: Option<String>,
    /// Seconds per slot, 1 to 3,600.
    #[arg(long = "block-time", default_value_t = DEFAULT_BLOCK_TIME)]
    pub block_time: u64,
    /// The file to write; an existing file is not replaced.
    #[arg(long)]
    pub out: PathBuf,
}

/// The flags of `team-lock verify`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct VerifyArgs {
    /// The published schedule.
    pub schedule: PathBuf,
    /// The network epoch the schedule must be for.
    #[arg(long)]
    pub epoch: String,
    /// The genesis date the schedule must count from; the epoch when absent.
    #[arg(long = "genesis-date")]
    pub genesis_date: Option<String>,
    /// Seconds per slot, 1 to 3,600.
    #[arg(long = "block-time", default_value_t = DEFAULT_BLOCK_TIME)]
    pub block_time: u64,
}

/// The three inputs of a schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    /// The network epoch, `YYYY-MM-DDTHH:MM:SSZ`.
    pub epoch: String,
    /// The instant the quarters count from, in the same form.
    pub genesis_date: String,
    /// Seconds per slot.
    pub block_time: u64,
}

/// Why a schedule is refused; the first four codes are the reference's (`teamlock.py`), the last is
/// only reachable with a profile other than the draft's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A time that is not `YYYY-MM-DDTHH:MM:SSZ`, not a real calendar time, or outside 1970 to 2^32 - 1.
    BadTime,
    /// A block time outside 1 to 3,600.
    BadBlockTime,
    /// A genesis date before the epoch.
    GenesisBeforeEpoch,
    /// An unlock slot, or its first second, past `u32`.
    SlotOverflow,
    /// The tranches add up past `u128` (a profile of other figures than the draft's).
    AmountOverflow,
}

impl Refusal {
    /// The stable name of the refusal.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::BadTime => "bad_time",
            Refusal::BadBlockTime => "bad_block_time",
            Refusal::GenesisBeforeEpoch => "genesis_before_epoch",
            Refusal::SlotOverflow => "slot_overflow",
            Refusal::AmountOverflow => "amount_overflow",
        }
    }
}

/// A `team-lock` command failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TeamLockError {
    /// The inputs give no schedule.
    #[error("{}: {detail}", code.code())]
    Refused {
        /// Which rule.
        code: Refusal,
        /// What was given.
        detail: String,
    },
    /// A file could not be read or written.
    #[error("{}: {reason}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// The file is not a schedule file.
    #[error("{}: not a schedule file: {reason}", path.display())]
    NotASchedule {
        /// The file.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// The schedule differs from the one recomputed.
    #[error("{} differs from the recomputed schedule:\n  {}", path.display(), differences.join("\n  "))]
    Differs {
        /// The file.
        path: PathBuf,
        /// One line per difference.
        differences: Vec<String>,
    },
}

/// One tranche of the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tranche {
    /// 1 to the profile's tranche count.
    pub index: u32,
    /// The unlock instant, `YYYY-MM-DDTHH:MM:SSZ`.
    pub unlock_time: String,
    /// The unlock instant in seconds since 1970-01-01T00:00:00Z.
    pub unlock_unix: i64,
    /// The first slot that starts at or after the unlock instant.
    pub unlock_slot: u32,
    /// Base units.
    pub amount: u128,
}

/// The schedule of a team lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// The inputs it was computed from.
    pub inputs: Inputs,
    /// The profile's status text.
    pub status: &'static str,
    /// The tranches in unlock order.
    pub tranches: Vec<Tranche>,
    /// The sum of the amounts.
    pub total: u128,
}

fn refused(code: Refusal, detail: impl fmt::Display) -> TeamLockError {
    TeamLockError::Refused {
        code,
        detail: detail.to_string(),
    }
}

fn read_time(text: &str) -> Result<i64, TeamLockError> {
    epoch_seconds(text)
        .map(i64::from)
        .ok_or_else(|| refused(Refusal::BadTime, format_args!("{text:?}")))
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The instant `months` calendar months after `unix`, with the day clamped to the target month's
/// last day, as seconds since 1970 and as text.
fn add_months(unix: i64, months: u64) -> Result<(i64, String), TeamLockError> {
    let at =
        UtcDateTime::from_unix_ms(unix * 1_000).ok_or_else(|| refused(Refusal::BadTime, unix))?;
    // Nothing past the year 9999 is written, and the cap keeps the arithmetic far from overflow.
    let months = i64::try_from(months)
        .ok()
        .filter(|months| *months <= 12 * 10_000)
        .ok_or_else(|| refused(Refusal::BadTime, format_args!("{months} months")))?;
    let index = at.year * 12 + i64::from(at.month) - 1 + months;
    let (year, month) = (index.div_euclid(12), index.rem_euclid(12) + 1);
    if year > 9_999 {
        return Err(refused(Refusal::BadTime, format_args!("year {year}")));
    }
    let day = i64::from(at.day).min(days_in_month(year, month));
    let (hour, minute, second) = (at.hour, at.minute, at.second);
    let seconds = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    let text = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    Ok((days_from_civil(year, month, day) * 86_400 + seconds, text))
}

/// The schedule of `inputs` under `profile`.
pub fn build(inputs: &Inputs, profile: &Profile) -> Result<Schedule, TeamLockError> {
    if !(1..=3_600).contains(&inputs.block_time) {
        return Err(refused(Refusal::BadBlockTime, inputs.block_time));
    }
    let epoch = read_time(&inputs.epoch)?;
    let genesis = read_time(&inputs.genesis_date)?;
    if genesis < epoch {
        return Err(refused(Refusal::GenesisBeforeEpoch, &inputs.genesis_date));
    }
    let mut tranches = Vec::new();
    let mut total = 0_u128;
    for index in 1..=profile.tranches {
        let months = u64::from(profile.first_months)
            + u64::from(index - 1) * u64::from(profile.interval_months);
        let (unlock_unix, unlock_time) = add_months(genesis, months)?;
        let waited = u64::try_from(unlock_unix - epoch)
            .map_err(|_| refused(Refusal::GenesisBeforeEpoch, &inputs.genesis_date))?;
        let slot = waited.div_ceil(inputs.block_time);
        let unlock_slot = u32::try_from(slot)
            .ok()
            .filter(|_| {
                slot.checked_mul(inputs.block_time)
                    .is_some_and(|start| u32::try_from(start).is_ok())
            })
            .ok_or_else(|| refused(Refusal::SlotOverflow, format_args!("tranche {index}")))?;
        total = total
            .checked_add(profile.tranche_amount)
            .ok_or_else(|| refused(Refusal::AmountOverflow, "total"))?;
        tranches.push(Tranche {
            index,
            unlock_time,
            unlock_unix,
            unlock_slot,
            amount: profile.tranche_amount,
        });
    }
    Ok(Schedule {
        inputs: inputs.clone(),
        status: STATUS,
        tranches,
        total,
    })
}

impl Schedule {
    /// The schedule file's text.
    pub fn to_json(&self) -> String {
        let tranches: Vec<String> = self
            .tranches
            .iter()
            .map(|t| {
                format!(
                    "    {{\"index\": {}, \"unlockTime\": \"{}\", \"unlockUnix\": {}, \"unlockSlot\": {}, \"amount\": \"{}\"}}",
                    t.index, t.unlock_time, t.unlock_unix, t.unlock_slot, t.amount
                )
            })
            .collect();
        format!(
            "{{\n  \"format\": \"{FORMAT}\",\n  \"status\": \"{}\",\n  \"epoch\": \"{}\",\n  \"genesisDate\": \"{}\",\n  \"blockTime\": {},\n  \"tranches\": [\n{}\n  ],\n  \"total\": \"{}\"\n}}\n",
            self.status,
            self.inputs.epoch,
            self.inputs.genesis_date,
            self.inputs.block_time,
            tranches.join(",\n"),
            self.total
        )
    }
}

/// The differences between the recomputed schedule and the published one, one line each.
fn compare(expected: &Value, actual: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let (Some(expected), Some(actual)) = (expected.as_object(), actual.as_object()) else {
        return vec!["the schedule is not an object".to_owned()];
    };
    for (key, want) in expected {
        match (key.as_str(), actual.get(key)) {
            (_, None) => out.push(format!("{key}: missing")),
            ("tranches", Some(found)) => out.extend(compare_tranches(want, found)),
            (_, Some(found)) if found != want => {
                out.push(format!("{key}: found {found}, expected {want}"));
            }
            _ => {}
        }
    }
    out.extend(
        actual
            .keys()
            .filter(|key| !expected.contains_key(*key))
            .map(|key| format!("{key:?}: not part of the schedule")),
    );
    out
}

fn compare_tranches(expected: &Value, actual: &Value) -> Vec<String> {
    let (Some(expected), Some(actual)) = (expected.as_array(), actual.as_array()) else {
        return vec!["tranches: not a list".to_owned()];
    };
    let mut out = Vec::new();
    if expected.len() != actual.len() {
        out.push(format!(
            "tranches: {} listed, expected {}",
            actual.len(),
            expected.len()
        ));
    }
    for (position, (want, found)) in expected.iter().zip(actual).enumerate() {
        let (Some(want), Some(found)) = (want.as_object(), found.as_object()) else {
            out.push(format!(
                "tranche at position {}: not an object",
                position + 1
            ));
            continue;
        };
        for (field, value) in want {
            match found.get(field) {
                None => out.push(format!("tranche {}: {field} missing", position + 1)),
                Some(got) if got != value => out.push(format!(
                    "tranche {}: {field} found {got}, expected {value}",
                    position + 1
                )),
                Some(_) => {}
            }
        }
        out.extend(
            found
                .keys()
                .filter(|key| !want.contains_key(*key))
                .map(|key| format!("tranche {}: {key:?} is not part of a tranche", position + 1)),
        );
    }
    out
}

/// The first key that an object of the JSON `text` holds twice: the parser keeps the last of two,
/// and another reader may keep the first, so such a file is not one schedule.
fn repeated_key(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    // One entry per open container: the keys seen so far for an object, `None` for an array.
    let mut open: Vec<Option<HashSet<String>>> = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'{' => open.push(Some(HashSet::new())),
            b'[' => open.push(None),
            b'}' | b']' => {
                open.pop();
            }
            b'"' => {
                let start = at;
                at += 1;
                while let Some(&inner) = bytes.get(at) {
                    match inner {
                        b'\\' => at += 2,
                        b'"' => break,
                        _ => at += 1,
                    }
                }
                let raw = text.get(start..=at)?;
                if text.get(at + 1..)?.trim_start().starts_with(':')
                    && let Some(Some(keys)) = open.last_mut()
                {
                    let key: String = serde_json::from_str(raw).ok()?;
                    if !keys.insert(key.clone()) {
                        return Some(key);
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Whether `text` is the schedule of `inputs` under the draft profile, and every difference when
/// it is not. `path` names the file in the error.
pub fn verify(path: &Path, text: &str, inputs: &Inputs) -> Result<(), TeamLockError> {
    let expected = build(inputs, &Profile::DRAFT)?;
    let not_a_schedule = |reason: String| TeamLockError::NotASchedule {
        path: path.to_owned(),
        reason,
    };
    let actual: Value = serde_json::from_str(text).map_err(|e| not_a_schedule(e.to_string()))?;
    let want: Value =
        serde_json::from_str(&expected.to_json()).map_err(|e| not_a_schedule(e.to_string()))?;
    let mut differences = compare(&want, &actual);
    if let Some(key) = repeated_key(text) {
        differences.insert(0, format!("{key:?}: appears twice in one object"));
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(TeamLockError::Differs {
            path: path.to_owned(),
            differences,
        })
    }
}

fn inputs_of(epoch: &str, genesis_date: Option<&str>, block_time: u64) -> Inputs {
    Inputs {
        epoch: epoch.to_owned(),
        genesis_date: genesis_date.unwrap_or(epoch).to_owned(),
        block_time,
    }
}

/// Run `command`; the line to print when it succeeds.
pub fn run(command: &TeamLockCommand) -> Result<String, TeamLockError> {
    match command {
        TeamLockCommand::Build(args) => {
            let inputs = inputs_of(&args.epoch, args.genesis_date.as_deref(), args.block_time);
            let schedule = build(&inputs, &Profile::DRAFT)?;
            let io = |e: std::io::Error| TeamLockError::Io {
                path: args.out.clone(),
                reason: e.to_string(),
            };
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&args.out)
                .map_err(io)?;
            // The file is this call's own (`create_new`): a failed write takes it away again, so
            // that a half-written schedule is never left behind to be read as a published one.
            let written = file
                .set_permissions(fs::Permissions::from_mode(0o644))
                .and_then(|()| file.write_all(schedule.to_json().as_bytes()))
                .and_then(|()| file.sync_all());
            if let Err(error) = written {
                let _ = fs::remove_file(&args.out);
                return Err(io(error));
            }
            Ok(format!(
                "Wrote {} tranches to {} ({STATUS})",
                schedule.tranches.len(),
                args.out.display()
            ))
        }
        TeamLockCommand::Verify(args) => {
            let inputs = inputs_of(&args.epoch, args.genesis_date.as_deref(), args.block_time);
            let text = fs::read_to_string(&args.schedule).map_err(|e| TeamLockError::Io {
                path: args.schedule.clone(),
                reason: e.to_string(),
            })?;
            verify(&args.schedule, &text, &inputs)?;
            Ok(format!(
                "{} equals the schedule recomputed from epoch {}, genesis date {} and block time {} ({STATUS})",
                args.schedule.display(),
                inputs.epoch,
                inputs.genesis_date,
                inputs.block_time
            ))
        }
    }
}
