//! The passphrase of the encrypted key files of one process, asked for once.
//!
//! A relay with a sealed node key and a forger with sealed consensus keys can run
//! in one process (the core role). They need one passphrase between them, so it is asked for once,
//! at the terminal (no echo) or read from `--passphrase-file`, kept by the first part that needs
//! it and handed to the other, and overwritten when the last part that holds the [`Unlocker`]
//! lets go of it. No environment variable and no flag carries the passphrase itself.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use heartwood_cli::key::Passphrase;

/// Where a process gets the passphrase of its encrypted key files, and the one copy of it that the
/// parts of the process share while they open their keys.
pub struct Unlocker {
    file: Option<PathBuf>,
    held: Mutex<Option<Passphrase>>,
}

impl Unlocker {
    /// An unlocker that reads the passphrase from `file`, or asks for it at the terminal.
    pub fn new(file: Option<PathBuf>) -> Arc<Unlocker> {
        Arc::new(Unlocker {
            file,
            held: Mutex::new(None),
        })
    }

    /// The passphrase. From a file it is read each time and kept nowhere: the file is on the disk
    /// anyway. From the terminal it is asked for the first time and then the same one, so that a
    /// person types it once; that copy is overwritten when the last holder of the unlocker lets go
    /// of it. The error, which names no secret, says what is missing and what to give when there is
    /// neither a terminal nor a file.
    pub fn passphrase(&self) -> Result<Passphrase, String> {
        self.passphrase_from(|file| {
            heartwood_cli::key::unlock_passphrase(file).map_err(|error| error.to_string())
        })
    }

    /// Overwrite the copy kept from a question at the terminal, now that the keys it opened are
    /// open: a later [`Unlocker::passphrase`] asks again.
    pub fn release(&self) {
        let released = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(released);
    }

    /// An unlocker that holds `text` as if it had been typed at the terminal (tests only).
    #[cfg(test)]
    pub(crate) fn typed(text: &str) -> Arc<Unlocker> {
        let unlock = Unlocker::new(None);
        *unlock.held.lock().unwrap() = Some(Passphrase::from_text(text));
        unlock
    }

    /// Whether a copy of a passphrase typed at the terminal is kept (tests only).
    #[cfg(test)]
    pub(crate) fn holds(&self) -> bool {
        self.held.lock().unwrap().is_some()
    }

    /// [`Unlocker::passphrase`], asking for it with `ask` (given the file, if any); the tests count
    /// the questions.
    fn passphrase_from(
        &self,
        ask: impl FnOnce(Option<&Path>) -> Result<Passphrase, String>,
    ) -> Result<Passphrase, String> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(passphrase) = held.as_ref() {
            return Ok(passphrase.clone());
        }
        let asked = ask(self.file.as_deref())?;
        if self.file.is_none() {
            *held = Some(asked.clone());
        }
        Ok(asked)
    }
}

impl std::fmt::Debug for Unlocker {
    /// The file's path; never the passphrase.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocker")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_passphrase_file_is_read_each_time_and_kept_nowhere() {
        let dir = std::env::temp_dir().join(format!("heartwood-unlock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pass");
        fs::write(&file, "a long enough passphrase\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let unlock = Unlocker::new(Some(file.clone()));
        assert!(unlock.passphrase().is_ok());
        // With the file gone a copy kept from the first read would still answer.
        fs::remove_file(&file).unwrap();
        let error = unlock.passphrase().unwrap_err();
        assert!(error.contains("pass"), "{error}");
        assert!(unlock.held.lock().unwrap().is_none());
        // The file's path is shown, a passphrase never is.
        assert!(format!("{unlock:?}").contains("pass"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_passphrase_typed_at_the_terminal_is_asked_for_once_and_a_file_each_time() {
        let counted = |unlock: &Unlocker, text: &'static str, asked: &mut u32| {
            unlock.passphrase_from(|_| {
                *asked += 1;
                Ok(Passphrase::from_text(text))
            })
        };
        // No file: the first question is the only one, whoever asks next.
        let terminal = Unlocker::new(None);
        let mut asked = 0;
        assert!(counted(&terminal, "first passphrase", &mut asked).is_ok());
        assert!(counted(&terminal, "second passphrase", &mut asked).is_ok());
        assert_eq!(asked, 1);
        assert!(terminal.held.lock().unwrap().is_some());
        // Released once the keys are open: the copy is gone and a later question is a new one.
        terminal.release();
        assert!(terminal.held.lock().unwrap().is_none());
        assert!(counted(&terminal, "third passphrase", &mut asked).is_ok());
        assert_eq!(asked, 2);
        // The copy goes when the last holder lets go; a failed question keeps nothing.
        let failing = Unlocker::new(None);
        assert!(
            failing
                .passphrase_from(|_| Err("no terminal".to_owned()))
                .is_err()
        );
        assert!(failing.held.lock().unwrap().is_none());
        // A file: asked every time, nothing kept.
        let file = Unlocker::new(Some(PathBuf::from("pass")));
        let mut asked = 0;
        for _ in 0..2 {
            assert!(counted(&file, "a passphrase", &mut asked).is_ok());
        }
        assert_eq!(asked, 2);
        assert!(file.held.lock().unwrap().is_none());
    }
}
