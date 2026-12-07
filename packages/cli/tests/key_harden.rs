//! The key commands keep the process's memory out of other processes' reach. This test is a file
//! of its own because it changes the test process's own limits: nothing else runs in it.

use heartwood_cli::key::harden_process;
use nix::sys::prctl::get_dumpable;
use nix::sys::resource::{Resource, getrlimit};

#[test]
fn a_key_command_is_not_dumpable_and_leaves_no_core_file() {
    assert!(harden_process());
    assert_eq!(get_dumpable(), Ok(false));
    assert_eq!(getrlimit(Resource::RLIMIT_CORE), Ok((0, 0)));
}
