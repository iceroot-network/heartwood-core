//! What the kernel says about the pages of a secret buffer: locked, left out of core files,
//! unlocked on drop, and one buffer's drop never unlocks another's. One test, so that nothing else
//! in the process changes the process's locked-memory figure meanwhile. Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use heartwood_memlock::SecretBuf;

/// The process's locked memory in kB (`VmLck`).
fn locked_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmLck:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The process's address space in kB (`VmSize`).
fn address_space_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmSize:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The `VmFlags` of the mapping that holds `address`.
fn flags_at(address: usize) -> Vec<String> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut inside = false;
    for line in smaps.lines() {
        if let Some((start, end)) = line
            .split_once(' ')
            .and_then(|(range, _)| range.split_once('-'))
            && let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            )
        {
            inside = start <= address && address < end;
        } else if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
            return flags.split_whitespace().map(str::to_owned).collect();
        }
    }
    panic!("no mapping holds {address:#x}");
}

#[test]
fn the_pages_of_a_secret_are_locked_and_private_and_unlocked_on_drop() {
    let base = locked_kb();
    let first = SecretBuf::from_slice(&[0x11; 32]);
    if !first.is_locked() {
        // The system refused to lock memory for this process (a limit of zero, a container):
        // then nothing here is locked, the buffer says so, and the refusal was counted. The
        // refused path itself is the other test's subject.
        assert!(
            heartwood_memlock::failure_count() > 0,
            "not locked and not reported"
        );
        assert_eq!(locked_kb(), base);
        return;
    }
    let page = locked_kb().checked_sub(base).unwrap();
    assert!(page >= 4, "one page is locked: {page} kB");
    let flags = flags_at(first.as_slice().as_ptr() as usize);
    for expected in ["lo", "dd", "wf"] {
        assert!(
            flags.iter().any(|f| f == expected),
            "{expected} in {flags:?}"
        );
    }

    let second = SecretBuf::from_slice(&[0x22; 32]);
    assert!(second.is_locked());
    assert_eq!(locked_kb(), base + 2 * page);
    assert_ne!(
        first.as_slice().as_ptr() as usize / 4096,
        second.as_slice().as_ptr() as usize / 4096,
        "each secret has pages of its own"
    );

    // Dropping the first leaves the second locked: they never shared a page.
    drop(first);
    assert_eq!(locked_kb(), base + page);
    assert_eq!(second.as_slice(), &[0x22; 32]);
    drop(second);
    assert_eq!(locked_kb(), base);

    // A buffer of two pages and a byte takes three pages and gives them back: the lock covers
    // the whole mapping, whatever its size.
    let wide = SecretBuf::with_capacity(2 * 4096 + 1);
    assert!(wide.is_locked());
    assert_eq!(locked_kb(), base + 3 * page);
    drop(wide);
    assert_eq!(locked_kb(), base);

    // The pages are given back to the system, not only unlocked: a megabyte is mapped for the
    // life of the buffer and unmapped when it is dropped.
    let space = address_space_kb();
    let big = SecretBuf::with_capacity(1 << 20);
    assert!(address_space_kb() >= space + 1000, "no mapping for 1 MiB");
    drop(big);
    assert!(
        address_space_kb() < space + 100,
        "the mapping was not given back: {} kB over",
        address_space_kb() - space
    );

    // Readers on two threads share a buffer (it is Send and Sync).
    let shared = std::sync::Arc::new(SecretBuf::from_slice(&[0x33; 32]));
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let shared = std::sync::Arc::clone(&shared);
            std::thread::spawn(move || shared.iter().all(|byte| *byte == 0x33))
        })
        .collect();
    for reader in readers {
        assert!(reader.join().unwrap());
    }
    drop(shared);
    assert_eq!(locked_kb(), base);

    // A clone is locked in its own pages too.
    let original = SecretBuf::from_slice(b"a seed of thirty-two bytes......");
    let copy = original.clone();
    assert!(copy.is_locked());
    assert_eq!(locked_kb(), base + 2 * page);
}
