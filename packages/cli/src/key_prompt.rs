//! A passphrase typed at the terminal: the prompt goes to `/dev/tty` and the answer is read from
//! it with the echo off, so a redirected input or output can neither supply nor capture it. The
//! answer is read a byte at a time into memory that is overwritten when it is dropped (no buffered
//! reader keeps a copy, and the buffer has its whole room from the start, so it is never moved to
//! a larger one that leaves a copy behind), and the terminal's settings are restored on every path
//! out. Signal keys are read as bytes while the prompt is up and end the command through the same
//! path, so a Ctrl-C never leaves the echo off; a terminal that closes before the line ends gives
//! no answer.

use std::fs::OpenOptions;
use std::io::{Read, Write};

use heartwood_memlock::SecretBuf;
use nix::sys::termios::{self, LocalFlags, SetArg, SpecialCharacterIndices, Termios};
use zeroize::{Zeroize, Zeroizing};

/// The longest answer read: more than a key file takes, so the library's own length check says so.
const LONGEST: usize = 4096;

/// Restores the terminal's settings when dropped.
struct Restore<'a> {
    tty: &'a std::fs::File,
    saved: Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(self.tty, SetArg::TCSAFLUSH, &self.saved);
    }
}

/// Ask for a passphrase with `prompt` on the terminal, the echo off. The line's end is not part of
/// the answer.
pub fn ask(prompt: &str) -> std::io::Result<SecretBuf> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|error| {
            std::io::Error::other(format!(
                "no terminal to ask on ({error}): give the passphrase with --passphrase-file"
            ))
        })?;
    let saved = termios::tcgetattr(&tty).map_err(std::io::Error::from)?;
    let mut silent = saved.clone();
    silent.local_flags.remove(LocalFlags::ECHO);
    // Signals off, so that Ctrl-C arrives as a byte this function answers by restoring the
    // terminal, where the default action would end the process with the echo still off.
    silent.local_flags.remove(LocalFlags::ISIG);
    // Not line by line either: the terminal would hold Ctrl-C in its line until the newline. Each
    // byte is read as it is typed, with backspace and Ctrl-U handled here, and a newline shown
    // after the answer, as the shell's prompt does.
    silent.local_flags.remove(LocalFlags::ICANON);
    for (index, value) in [
        (SpecialCharacterIndices::VMIN, 1),
        (SpecialCharacterIndices::VTIME, 0),
    ] {
        if let Some(slot) = silent.control_chars.get_mut(index as usize) {
            *slot = value;
        }
    }
    termios::tcsetattr(&tty, SetArg::TCSAFLUSH, &silent).map_err(std::io::Error::from)?;
    let _restore = Restore { tty: &tty, saved };
    (&tty).write_all(prompt.as_bytes())?;
    (&tty).flush()?;
    // The whole room the answer may take, in pages of their own locked out of swap where the
    // system allows: the typed bytes are kept in that buffer only, and the buffer is never moved to
    // a larger one with an earlier copy of the passphrase left behind in the heap. Each byte
    // passes through a one-byte array that is wiped as soon as it is read (and the local that
    // takes it for the match lives in a register for a moment: not a place a secret is kept).
    let mut answer = SecretBuf::with_capacity(LONGEST);
    let mut byte = Zeroizing::new([0u8; 1]);
    let ended = |result: std::io::Result<SecretBuf>| {
        let _ = (&tty).write_all(b"\n");
        result
    };
    while (&tty).read(&mut *byte)? != 0 {
        let [read] = *byte;
        byte.zeroize();
        match read {
            b'\n' | b'\r' => return ended(Ok(answer)),
            // Ctrl-C, Ctrl-\ (the signal keys, now plain bytes) and Ctrl-D end the command.
            0x03 | 0x04 | 0x1c => return ended(Err(std::io::Error::other("interrupted"))),
            // Backspace and delete take back a UTF-8 character; Ctrl-U the whole answer.
            0x08 | 0x7f => while answer.pop().is_some_and(|last| last & 0xc0 == 0x80) {},
            0x15 => answer.clear(),
            _ if answer.len() >= LONGEST => {
                return ended(Err(std::io::Error::other("the passphrase is too long")));
            }
            _ => {
                if let Err(full) = answer.push(read) {
                    return ended(Err(std::io::Error::other(full)));
                }
            }
        }
    }
    // The terminal went away (a hang-up) before the line ended: what was typed is not an answer.
    ended(Err(std::io::Error::other(
        "the terminal closed before the line ended",
    )))
}
