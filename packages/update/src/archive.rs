//! The release archive: a gzip-compressed tar holding exactly
//! `heartwood`, `LICENSE`, `NOTICE` and `BUILD-INFO.txt`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;

use crate::UpdateError;
use crate::error::At;

/// Maximum compressed archive size.
pub const ARCHIVE_MAX: u64 = 64 * 1024 * 1024;

/// Maximum total size of extracted release members.
pub const UNPACKED_MAX: u64 = 128 * 1024 * 1024;

/// Maximum decompressed archive size, including TAR metadata.
const DECOMPRESSED_MAX: u64 = UNPACKED_MAX + 1024 * 1024;

/// Required release archive members.
pub const MEMBERS: [&str; 4] = ["heartwood", "LICENSE", "NOTICE", "BUILD-INFO.txt"];

const BLOCK: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    pub binary: PathBuf,
    pub build_info: PathBuf,
    pub dir: PathBuf,
}

fn text(field: &[u8]) -> &[u8] {
    field.split(|&b| b == 0).next().unwrap_or_default()
}

fn octal(field: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(text(field)).ok()?.trim_matches(' ');
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, 8).ok()
}

fn header(block: &[u8; BLOCK]) -> Result<(String, u8, u64), UpdateError> {
    let bad = |what: &str| UpdateError::Archive(what.to_owned());
    let field = |start: usize, len: usize| block.get(start..start + len).unwrap_or_default();

    let magic = field(257, 8);
    if magic != b"ustar\x0000" && magic != b"ustar  \x00" {
        return Err(bad("not a ustar archive"));
    }

    let stored = octal(field(148, 8))
        .ok_or_else(|| bad("a header has no checksum"))?;

    let sum: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            u64::from(if (148..156).contains(&i) { b' ' } else { b })
        })
        .sum();

    if sum != stored {
        return Err(bad("a header's checksum is wrong (a damaged download?)"));
    }

    let mut name = String::from_utf8(text(field(0, 100)).to_vec())
        .map_err(|_| bad("a name is not text"))?;

    let prefix = text(field(345, 155));
    if magic == b"ustar\x0000" && !prefix.is_empty() {
        name = format!("{}/{name}", String::from_utf8_lossy(prefix));
    }

    let size = octal(field(124, 12))
        .ok_or_else(|| bad("a header has no size"))?;

    Ok((name, field(156, 1).first().copied().unwrap_or(0), size))
}

fn block(reader: &mut impl Read) -> Result<[u8; BLOCK], UpdateError> {
    let mut buffer = [0_u8; BLOCK];

    reader.read_exact(&mut buffer).map_err(|error| {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => {
                UpdateError::Archive("it ends before its end marker".to_owned())
            }
            _ => UpdateError::Archive(error.to_string()),
        }
    })?;

    Ok(buffer)
}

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
    let file = File::open(archive).at(archive)?;
    let length = file.metadata().at(archive)?.len();

    if length > ARCHIVE_MAX {
        return Err(UpdateError::TooLarge {
            name: archive.display().to_string(),
            limit: ARCHIVE_MAX,
        });
    }

    // Bound decompressed output to prevent oversized gzip archives.
    let decoder = MultiGzDecoder::new(file.take(ARCHIVE_MAX));
    let mut reader = decoder.take(DECOMPRESSED_MAX + 1);

    let mut total: u64 = 0;
    let mut seen: Vec<&str> = Vec::new();

    loop {
        let header_block = block(&mut reader)?;

        if header_block.iter().all(|&b| b == 0) {
            // TAR requires two consecutive zero blocks.
            let second = block(&mut reader)?;

            if second.iter().any(|&byte| byte != 0) {
                return Err(UpdateError::Archive(
                    "the tar end marker has only one zero block".to_owned(),
                ));
            }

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
                UpdateError::Archive(format!(
                    "it holds {name:?}, which a release does not"
                ))
            })?;

        if seen.contains(&member) {
            return Err(UpdateError::Archive(
                format!("it holds {member} twice")
            ));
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
            .at(&path)?;

        written.push(path.clone());

        let copied = io::copy(&mut (&mut reader).take(size), &mut out)
            .map_err(|error| UpdateError::Archive(error.to_string()))?;

        if copied != size {
            return Err(UpdateError::Archive(
                format!("{member} is cut short")
            ));
        }

        out.flush().and_then(|()| out.sync_all()).at(&path)?;

        let padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;

        let skipped = io::copy(
            &mut (&mut reader).take(padding),
            &mut io::sink(),
        )
        .map_err(|error| UpdateError::Archive(error.to_string()))?;

        if skipped != padding {
            return Err(UpdateError::Archive(
                format!("{member} has incomplete padding")
            ));
        }
    }

    // Read to gzip EOF to validate the gzip CRC32 and ISIZE trailer.
    // Only zero padding is allowed after the TAR end marker.
    let mut trailing = [0_u8; BLOCK];

    loop {
        let read = reader
            .read(&mut trailing)
            .map_err(|error| UpdateError::Archive(error.to_string()))?;

        if read == 0 {
            break;
        }

        if trailing[..read].iter().any(|&byte| byte != 0) {
            return Err(UpdateError::Archive(
                "it has non-zero data after the tar end marker".to_owned(),
            ));
        }
    }

    // Reject archives that exceed the decompressed size limit.
    if reader.limit() == 0 {
        return Err(UpdateError::TooLarge {
            name: "the decompressed release archive".to_owned(),
            limit: DECOMPRESSED_MAX,
        });
    }

    if let Some(missing) = MEMBERS
        .into_iter()
        .find(|member| !seen.contains(member))
    {
        return Err(UpdateError::Archive(
            format!("it has no {missing}")
        ));
    }

    Ok(Unpacked {
        binary: into.join("heartwood"),
        build_info: into.join("BUILD-INFO.txt"),
        dir: into.to_path_buf(),
    })
}
