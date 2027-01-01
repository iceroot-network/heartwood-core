//! Protected receipt register. The caller owns the private directory, holds
//! the stopped locks for changes and verifies signatures and replay separately.
use super::{BODY, RECEIPT};
use heartwood_primitives::{hash::sha256, hex};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const MAX: u64 = 1024;
const HEAD: &str = "head";
const NEXT: &str = ".head.new";

fn bad() -> io::Error {
    io::Error::other("inconsistent or interrupted history trust register")
}

fn read(dir: &Path, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    let path = dir.join(name);
    let m = path.symlink_metadata()?;
    if !m.is_file() || m.uid() != dir.metadata()?.uid() || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(bad());
    }
    Ok(bytes)
}

fn mark(number: u64, receipt: &[u8]) -> io::Result<Vec<u8>> {
    let n = number.to_le_bytes();
    if receipt.len() != RECEIPT || receipt.first() != Some(&1) || receipt.get(1..9) != Some(&n) {
        return Err(bad());
    }
    let digest = sha256(receipt.get(..BODY).ok_or_else(bad)?);
    Ok([n.as_slice(), &digest].concat())
}

// Even an empty temporary file binds a retry to the exact signed bytes.
fn temporary(receipt: &[u8]) -> String {
    format!(".pending-{}", hex::encode(&sha256(receipt)))
}

fn inspect(dir: &Path, retry: Option<&[u8]>) -> io::Result<Vec<Vec<u8>>> {
    let mut names = BTreeSet::new();
    for entry in dir.read_dir()? {
        if names.len() >= MAX as usize + 2 {
            return Err(bad());
        }
        names.insert(entry?.file_name().into_string().map_err(|_| bad())?);
    }
    if !names.remove(HEAD) {
        return Err(bad());
    }
    let head = read(dir, HEAD, 40)?;
    let count = u64::from_le_bytes(*head.first_chunk().ok_or_else(bad)?);
    if count > MAX {
        return Err(bad());
    }
    let mut receipts = Vec::new();
    let mut expected = vec![0; 40];
    for number in 1..=count {
        let name = format!("{number}.receipt");
        if !names.remove(&name) {
            return Err(bad());
        }
        let receipt = read(dir, &name, RECEIPT)?;
        expected = mark(number, &receipt)?;
        receipts.push(receipt);
    }
    if head != expected {
        return Err(bad());
    }
    if !names.is_empty() {
        let bytes = retry.ok_or_else(bad)?;
        let next = mark(count + 1, bytes)?;
        let pending = temporary(bytes);
        let numbered = format!("{}.receipt", count + 1);
        if names.remove(&pending) {
            if !bytes.starts_with(&read(dir, &pending, RECEIPT)?) {
                return Err(bad());
            }
        } else if !names.remove(&numbered)
            || read(dir, &numbered, RECEIPT)? != bytes
            || (names.remove(NEXT) && !next.starts_with(&read(dir, NEXT, 40)?))
        {
            return Err(bad());
        }
        if !names.is_empty() || count == MAX {
            return Err(bad());
        }
    }
    // Settle a visible head rename after an ambiguous directory sync.
    File::open(dir)?.sync_all()?;
    Ok(receipts)
}

pub(super) fn load(dir: &Path, retry: Option<&[u8]>) -> Result<Vec<Vec<u8>>, String> {
    inspect(dir, retry).map_err(|e| format!("history trust register: {e}"))
}

pub(super) fn install(dir: &Path, prior: &[Vec<u8>], receipt: &[u8]) -> Result<(), String> {
    append(
        dir,
        prior,
        receipt,
        #[cfg(test)]
        || Ok(()),
    )
    .map_err(|e| format!("install history receipt: {e}"))
}

fn append(
    dir: &Path,
    prior: &[Vec<u8>],
    receipt: &[u8],
    #[cfg(test)] mut fence: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if prior.len() >= MAX as usize || inspect(dir, Some(receipt))? != prior {
        return Err(bad());
    }
    let number = prior.len() as u64 + 1;
    let next = mark(number, receipt)?;
    let parent = File::open(dir)?;
    let numbered = format!("{number}.receipt");
    for (tmp, name, bytes) in [
        (temporary(receipt), numbered.as_str(), receipt),
        (NEXT.to_owned(), HEAD, next.as_slice()),
    ] {
        let path = dir.join(name);
        // An interrupted attempt may have already published this exact
        // numbered file. It can never be replaced, even during a retry.
        if name != HEAD && path.try_exists()? {
            if read(dir, name, RECEIPT)? != receipt {
                return Err(bad());
            }
        } else {
            let source = dir.join(&tmp);
            let (mut file, remaining) = if source.try_exists()? {
                let prefix = read(dir, &tmp, bytes.len())?;
                let rest = bytes.strip_prefix(prefix.as_slice()).ok_or_else(bad)?;
                (OpenOptions::new().append(true).open(&source)?, rest)
            } else {
                let file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&source)?;
                (file, bytes)
            };
            #[cfg(test)]
            fence()?;
            file.write_all(remaining)?;
            #[cfg(test)]
            fence()?;
            file.sync_all()?;
            #[cfg(test)]
            fence()?;
            drop(file);
            fs::rename(&source, path)?;
            #[cfg(test)]
            fence()?;
        }
        parent.sync_all()?;
        #[cfg(test)]
        fence()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::Scratch;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fresh(name: &str) -> Scratch {
        let dir = Scratch::new(name);
        let mut head = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.path().join(HEAD))
            .unwrap();
        head.write_all(&[0; 40]).unwrap();
        dir
    }

    fn receipt(number: u64) -> Vec<u8> {
        let mut bytes = vec![1; RECEIPT];
        bytes[1..9].copy_from_slice(&number.to_le_bytes());
        bytes
    }

    #[test]
    fn interrupted_install_only_resumes_the_identical_receipt() {
        let first = receipt(1);
        let next = receipt(2);
        let mut other = next.clone();
        other[BODY] ^= 1;
        for cut in 1..=10 {
            let dir = fresh("trust-cuts");
            let path = dir.path();
            install(path, &[], &first).unwrap();
            let prior = load(path, None).unwrap();
            let mut step = 0;
            append(path, &prior, &next, || {
                step += 1;
                if step == cut {
                    Err(io::Error::other("cut"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(step, cut);
            if cut < 9 {
                assert!(load(path, None).is_err());
                assert!(load(path, Some(&other)).is_err());
                assert!(install(path, &prior, &other).is_err());
                assert_eq!(load(path, Some(&next)).unwrap(), prior);
                install(path, &prior, &next).unwrap();
            }
            assert_eq!(load(path, None).unwrap(), [first.clone(), next.clone()]);
            assert!(install(path, &prior, &other).is_err());
            assert_eq!(fs::read(path.join("2.receipt")).unwrap(), next);
        }
    }

    #[test]
    fn private_files_only_and_partial_temps_are_checked() {
        let dir = fresh("trust-temp");
        let path = dir.path();
        let bytes = receipt(1);
        let temp = path.join(temporary(&bytes));
        fs::write(&temp, &bytes[..32]).unwrap();
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(path, None).is_err());
        install(path, &[], &bytes).unwrap();
        let file = path.join("1.receipt");
        let saved = dir.path().join("saved");
        fs::hard_link(&file, &saved).unwrap();
        assert!(load(path, None).is_err());
        fs::remove_file(saved).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(path, None).is_err());
        fs::remove_file(&file).unwrap();
        symlink(path.join(HEAD), &file).unwrap();
        assert!(load(path, None).is_err());
    }

    #[test]
    fn missing_extra_truncated_and_rolled_back_receipts_stop_use() {
        let dir = fresh("trust-damage");
        let path = dir.path();
        let head = path.join(HEAD);
        let first = receipt(1);
        install(path, &[], &first).unwrap();
        let prior = fs::read(&head).unwrap();
        install(path, &[first], &receipt(2)).unwrap();
        let current = fs::read(&head).unwrap();
        for wrong in [prior, vec![0; 40], current[..39].to_vec(), vec![255; 40]] {
            fs::write(&head, wrong).unwrap();
            assert!(load(path, None).is_err());
        }
        fs::write(&head, &current).unwrap();
        assert_eq!(load(path, None).unwrap().len(), 2);
        let last = path.join("2.receipt");
        let mut changed = receipt(2);
        changed[BODY - 1] ^= 1;
        fs::write(&last, changed).unwrap();
        assert!(load(path, None).is_err());
        fs::write(&last, &receipt(2)[..RECEIPT - 1]).unwrap();
        assert!(load(path, None).is_err());
        fs::write(&last, receipt(2)).unwrap();
        fs::remove_file(path.join("1.receipt")).unwrap();
        assert!(load(path, None).is_err());
        fs::remove_file(head).unwrap();
        assert!(load(path, None).is_err());
    }
}
