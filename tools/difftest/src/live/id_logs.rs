//! The anchored log readers of the live runs: every marker is read from the start of a line's
//! message, after the time, the level and any colour code, never anywhere inside a line, so a text
//! that a peer, a memo or a TLS alert put inside its own message cannot pass for a marker (the
//! logger writes one line per call and escapes control characters, but a marker matched in the
//! middle of a line could still be forged by outside text inside it).
//!
//! The marker set is fixed here, from the messages of the code at the time of writing; the first
//! run's logs confirm each text.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::run::Res;

/// A message a verdict reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Marker {
    /// A ban of an address, a node id or a subnet.
    Banning,
    /// A protocol violation by a peer.
    ProtocolViolation,
    /// A refused block.
    RefusedBlock,
    /// A dropped socket.
    DroppedSocket,
    /// A refused connection, TLS connection or frame.
    RefusedConnection,
    /// The conservation rule stopped the node.
    ConservationViolation,
    /// A fork was detected and the node rolls back.
    ForkDetected,
    /// A rollback started.
    RollingBack,
    /// An attestation could not be made or taken.
    AttestationFailure,
    /// A peer was accepted.
    AcceptedPeer,
}

impl Marker {
    /// The text a message of this kind begins with.
    pub fn text(self) -> &'static str {
        match self {
            Marker::Banning => "Banning",
            Marker::ProtocolViolation => "Protocol violation",
            Marker::RefusedBlock => "Refused new block",
            Marker::DroppedSocket => "Dropped the socket of",
            Marker::RefusedConnection => "Refused a",
            Marker::ConservationViolation => "conservation_violation at height",
            Marker::ForkDetected => "Fork detected",
            Marker::RollingBack => "Rolling back the blockchain",
            Marker::AttestationFailure => "Attestation:",
            Marker::AcceptedPeer => "Accepted new peer",
        }
    }

    /// Every marker, the longer texts before the shorter ones that could share a start.
    pub fn all() -> [Marker; 10] {
        [
            Marker::ConservationViolation,
            Marker::ProtocolViolation,
            Marker::RefusedBlock,
            Marker::RefusedConnection,
            Marker::DroppedSocket,
            Marker::ForkDetected,
            Marker::RollingBack,
            Marker::AttestationFailure,
            Marker::AcceptedPeer,
            Marker::Banning,
        ]
    }

    /// Whether a ban or a drop of this kind is a fault of the peer that a run must not see outside
    /// its fault windows.
    pub fn is_fault(self) -> bool {
        matches!(
            self,
            Marker::Banning
                | Marker::ProtocolViolation
                | Marker::RefusedBlock
                | Marker::ConservationViolation
        )
    }
}

/// One formatted line of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The time in milliseconds since 1970 (UTC), when the stamp is a date.
    pub at_ms: Option<i64>,
    /// The level in capitals.
    pub level: String,
    /// The message, without the time, the level and any colour code.
    pub message: String,
}

/// `text` without ANSI escape sequences.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        for e in chars.by_ref() {
            if e.is_ascii_alphabetic() {
                break;
            }
        }
    }
    out
}

/// The line `[YYYY-MM-DD HH:MM:SS.mmm] LEVEL: message`, or `None` for a line that is not formatted
/// (a continuation, a blank line).
pub fn parse_line(raw: &str) -> Option<Line> {
    let bare = strip_ansi(raw);
    let rest = bare.strip_prefix('[')?;
    let (stamp, rest) = rest.split_once("] ")?;
    let (level, message) = match rest.split_once(": ") {
        Some(parts) => parts,
        // An empty message leaves `LEVEL:` at the end.
        None => (rest.strip_suffix(':')?, ""),
    };
    let level = level.trim();
    if level.is_empty() || !level.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some(Line {
        at_ms: stamp_ms(stamp),
        level: level.to_owned(),
        message: message.to_owned(),
    })
}

/// The unix milliseconds of `YYYY-MM-DD HH:MM:SS.mmm`.
fn stamp_ms(stamp: &str) -> Option<i64> {
    let (date, time) = stamp.split_once(' ')?;
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let (clock, millis) = time.split_once('.')?;
    let mut t = clock.split(':');
    let (h, mi, s): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    let ms: i64 = millis.parse().ok()?;
    Some((days_from_civil(y, m, day) * 86_400 + h * 3_600 + mi * 60 + s) * 1_000 + ms)
}

/// The days from 1970-01-01 to the civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The marker a message begins with, if any. Anchored at the start of the message: text inside the
/// message never counts.
pub fn marker_of(message: &str) -> Option<Marker> {
    Marker::all()
        .into_iter()
        .find(|marker| message.starts_with(marker.text()))
}

/// The formatted lines of `text`.
pub fn lines_of(text: &str) -> Vec<Line> {
    text.lines().filter_map(parse_line).collect()
}

/// The formatted lines of every file of the log directory `dir`, in file-name order, or none when
/// the directory does not exist (a node that never started).
pub fn read_dir(dir: &Path) -> Res<Vec<Line>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    files.retain(|p| p.is_file() && p.extension().is_none_or(|e| e != "gz"));
    files.sort();
    let mut lines = Vec::new();
    for file in files {
        let bytes = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        lines.extend(lines_of(&String::from_utf8_lossy(&bytes)));
    }
    Ok(lines)
}

/// How often each marker appears in `lines`.
pub fn tally(lines: &[Line]) -> BTreeMap<Marker, usize> {
    let mut out = BTreeMap::new();
    for line in lines {
        if let Some(marker) = marker_of(&line.message) {
            *out.entry(marker).or_default() += 1;
        }
    }
    out
}

/// The first line of `marker` in `lines`.
pub fn first(lines: &[Line], marker: Marker) -> Option<&Line> {
    lines
        .iter()
        .find(|line| marker_of(&line.message) == Some(marker))
}

/// The fault markers of `lines` that fall outside every window `(start_ms, end_ms)`; a line with
/// no readable time counts as outside.
pub fn faults_outside<'a>(lines: &'a [Line], windows: &[(i64, i64)]) -> Vec<&'a Line> {
    lines
        .iter()
        .filter(|line| marker_of(&line.message).is_some_and(Marker::is_fault))
        .filter(|line| {
            line.at_ms
                .is_none_or(|at| !windows.iter().any(|(from, to)| *from <= at && at <= *to))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAN: &str = "[2026-11-01 10:00:05.250] INFO: Banning 127.0.0.12 for 10s. Reason: slow";

    #[test]
    fn a_line_is_read_as_time_level_and_message() {
        let line = parse_line(BAN).unwrap();
        assert_eq!(line.level, "INFO");
        assert!(line.message.starts_with("Banning 127.0.0.12"));
        // 2026-11-01 10:00:05.250 UTC.
        assert_eq!(line.at_ms, Some(1_793_527_205_250));
    }

    #[test]
    fn the_civil_date_arithmetic_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 1, 1), 20_454);
    }

    #[test]
    fn colour_codes_and_an_empty_message_are_handled() {
        let coloured =
            "[2026-11-01 10:00:05.250] \u{1b}[32mINFO\u{1b}[39m: \u{1b}[36mBanning x\u{1b}[39m";
        assert_eq!(
            marker_of(&parse_line(coloured).unwrap().message),
            Some(Marker::Banning)
        );
        let empty = parse_line("[2026-11-01 10:00:05.250] INFO:").unwrap();
        assert_eq!(empty.message, "");
        assert_eq!(parse_line("a continuation line"), None);
        assert_eq!(parse_line(""), None);
    }

    #[test]
    fn a_marker_is_read_from_the_start_of_the_message_only() {
        // A peer's text that carries a whole known message inside its own line is no marker.
        let inside = "[2026-11-01 10:00:05.250] INFO: Peer said: Banning 127.0.0.12 for 10s";
        assert_eq!(marker_of(&parse_line(inside).unwrap().message), None);
        let at_start = parse_line(BAN).unwrap();
        assert_eq!(marker_of(&at_start.message), Some(Marker::Banning));
        let stop = "[2026-11-01 10:00:05.250] ERROR: conservation_violation at height 9: ROOT; stopping the node";
        assert_eq!(
            marker_of(&parse_line(stop).unwrap().message),
            Some(Marker::ConservationViolation)
        );
    }

    #[test]
    fn faults_are_counted_outside_the_windows_only() {
        let text = format!(
            "{BAN}\n[2026-11-01 10:05:00.000] INFO: Banning 127.0.0.13 for 10s. Reason: x\n\
             [2026-11-01 10:05:01.000] INFO: Accepted new peer 127.0.0.13:27668\n"
        );
        let lines = lines_of(&text);
        assert_eq!(tally(&lines)[&Marker::Banning], 2);
        let first_ban = lines[0].at_ms.unwrap();
        let window = (first_ban - 1_000, first_ban + 1_000);
        let outside = faults_outside(&lines, &[window]);
        assert_eq!(outside.len(), 1);
        assert!(outside[0].message.contains("127.0.0.13"));
        assert_eq!(faults_outside(&lines, &[]).len(), 2);
    }

    #[test]
    fn a_missing_log_directory_is_no_lines() {
        assert!(
            read_dir(Path::new("/nonexistent/log/dir"))
                .unwrap()
                .is_empty()
        );
    }
}
