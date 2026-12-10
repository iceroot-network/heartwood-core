//! The release archive: a gzip-compressed tar holding exactly `heartwood`, `LICENSE`, `NOTICE` and
//! `BUILD-INFO.txt`.
//!
//! The reader is written here and is small on purpose. It reads ustar headers (the POSIX magic and
//! GNU tar's), checks each header's checksum, accepts only regular files with the four names above
//! (a leading `./` and a `./` directory entry are tolerated), each once, and stops at the end
//! marker. Links, devices, long-name and extended headers, other names and repeated names are
//! refused. Each file is written with `O_EXCL` into a directory the caller owns; the binary gets
//! mode 0755 and the others 0644. The archive must be at most 64 MiB and its files together at most
//! 128 MiB.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;

use crate::UpdateError;

/// The largest archive accepted.
pub const ARCHIVE_MAX: u64 = 64 * 1024 * 1024;

/// The largest total size of the files in an archive.
pub const UNPACKED_MAX: u64 = 128 * 1024 * 1024;

/// The files a release archive holds, all of them required.
pub const MEMBERS: [&str; 4] = ["heartwood", "LICENSE", "NOTICE", "BUILD-INFO.txt"];

const BLOCK: usize = 512;

/// The files of an unpacked archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    /// The node binary.
    pub binary: PathBuf,
    /// `BUILD-INFO.txt`.
    pub build_info: PathBuf,
    /// The directory that holds all four.
    pub dir: PathBuf,
}

/// The NUL-terminated text of a header field.
fn text(field: &[u8]) -> &[u8] {
    field.split(|&b| b == 0).next().unwrap_or_default()
}

/// An octal header field (spaces and NULs around it allowed).
fn octal(field: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(text(field)).ok()?.trim_matches(' ');
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, 8).ok()
}

/// The member name and size in the header `block`, after its checks.
fn header(block: &[u8; BLOCK]) -> Result<(String, u8, u64), UpdateError> {
    let bad = |what: &str| UpdateError::Archive(what.to_owned());
    let field = |start: usize, len: usize| block.get(start..start + len).unwrap_or_default();
    let magic = field(257, 8);
    if magic != b"ustar\x0000" && magic != b"ustar  \x00" {
        return Err(bad("not a ustar archive"));
    }
    let stored = octal(field(148, 8)).ok_or_else(|| bad("a header has no checksum"))?;
    let sum: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if sum != stored {
        return Err(bad("a header's checksum is wrong (a damaged download?)"));
    }
    let mut name =
        String::from_utf8(text(field(0, 100)).to_vec()).map_err(|_| bad("a name is not text"))?;
    let prefix = text(field(345, 155));
    if magic == b"ustar\x0000" && !prefix.is_empty() {
        name = format!("{}/{name}", String::from_utf8_lossy(prefix));
    }
    let size = octal(field(124, 12)).ok_or_else(|| bad("a header has no size"))?;
    Ok((name, field(156, 1).first().copied().unwrap_or(0), size))
}

/// Read a whole block, or `None` at a clean end of the stream.
fn block(reader: &mut impl Read) -> Result<Option<[u8; BLOCK]>, UpdateError> {
    let mut buffer = [0_u8; BLOCK];
    let mut filled = 0;
    while filled < BLOCK {
        let rest = buffer.get_mut(filled..).unwrap_or_default();
        match reader.read(rest) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(UpdateError::Archive("it ends inside a block".to_owned())),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(UpdateError::Archive(error.to_string())),
        }
    }
    Ok(Some(buffer))
}

/// Unpack the archive at `archive` into the directory `into`, which must exist and be empty of the
/// four names. On an error, the files written so far are removed.
pub fn unpack(archive: &Path, into: &Path) -> Result<Unpacked, UpdateError> {
    let mut written: Vec<PathBuf> = Vec::new();
    let outcome = unpack_into(archive, into, &mut written);
    if outcome.is_err() {
        for path in &written {
            let _ = fs::remove_file(path);
        }
    }
    outcome
}

fn unpack_into(
    archive: &Path,
    into: &Path,
    written: &mut Vec<PathBuf>,
) -> Result<Unpacked, UpdateError> {
    let file = File::open(archive).map_err(|error| UpdateError::io(archive, &error))?;
    let length = file
        .metadata()
        .map_err(|error| UpdateError::io(archive, &error))?
        .len();
    if length > ARCHIVE_MAX {
        return Err(UpdateError::TooLarge {
            name: archive.display().to_string(),
            limit: ARCHIVE_MAX,
        });
    }
    let mut reader = GzDecoder::new(file.take(ARCHIVE_MAX));
    let mut total: u64 = 0;
    let mut seen: Vec<&str> = Vec::new();
    loop {
        let header_block = block(&mut reader)?
            .ok_or_else(|| UpdateError::Archive("it has no end marker".to_owned()))?;
        if header_block.iter().all(|&b| b == 0) {
            break;
        }
        let (name, kind, size) = header(&header_block)?;
        let name = name.strip_prefix("./").unwrap_or(&name);
        if name.is_empty() && kind == b'5' {
            continue;
        }
        let member = MEMBERS
            .into_iter()
            .find(|member| *member == name && (kind == b'0' || kind == 0))
            .ok_or_else(|| {
                UpdateError::Archive(format!("it holds {name:?}, which a release does not"))
            })?;
        if seen.contains(&member) {
            return Err(UpdateError::Archive(format!("it holds {member} twice")));
        }
        seen.push(member);
        total = total.saturating_add(size);
        if total > UNPACKED_MAX {
            return Err(UpdateError::TooLarge {
                name: "the unpacked release".to_owned(),
                limit: UNPACKED_MAX,
            });
        }
        let path = into.join(member);
        let mode = if member == "heartwood" { 0o755 } else { 0o644 };
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .map_err(|error| UpdateError::io(&path, &error))?;
        written.push(path.clone());
        let copied = io::copy(&mut (&mut reader).take(size), &mut out)
            .map_err(|error| UpdateError::Archive(error.to_string()))?;
        if copied != size {
            return Err(UpdateError::Archive(format!("{member} is cut short")));
        }
        out.flush()
            .and_then(|()| out.sync_all())
            .map_err(|error| UpdateError::io(&path, &error))?;
        let padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        io::copy(&mut (&mut reader).take(padding), &mut io::sink())
            .map_err(|error| UpdateError::Archive(error.to_string()))?;
    }
    if let Some(missing) = MEMBERS.into_iter().find(|member| !seen.contains(member)) {
        return Err(UpdateError::Archive(format!("it has no {missing}")));
    }
    Ok(Unpacked {
        binary: into.join("heartwood"),
        build_info: into.join("BUILD-INFO.txt"),
        dir: into.to_path_buf(),
    })
}
