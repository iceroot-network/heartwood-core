//! A daemon supervisor holds nothing of its caller's: a lock that the caller held on an inherited
//! descriptor (a job runner's, on descriptor 9) is free as soon as the caller lets go of it, while
//! the supervisor and its node keep running. This is its own test file with one test, because the
//! descriptor is inheritable for the whole process while it runs: no other spawn may share it.

#![cfg(feature = "test-child")]

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use heartwood_cli::process;
use heartwood_cli::seams::{Instance, Role, SupervisedStatus};
use heartwood_cli::supervisor::state::SupervisorState;
use heartwood_kernel::paths::Paths;
use nix::fcntl::{FcntlArg, FdFlag, fcntl};

const CHILD: &str = env!("CARGO_BIN_EXE_test-child");

/// Ends the instance when the test ends, whatever its outcome.
struct Running(Instance);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = process::kill(&self.0);
    }
}

fn instance(root: &Path) -> Instance {
    Instance {
        token: "t".into(),
        network: "devnet".into(),
        role: Role::Relay,
        paths: Paths {
            config: root.join("config"),
            data: root.join("data"),
            cache: root.join("cache"),
            log: root.join("log"),
            temp: root.join("temp"),
        },
    }
}

#[test]
fn a_lock_the_caller_held_is_free_once_the_caller_lets_go_while_the_daemon_runs() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-supervisor-inherited")
        .join("lock");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let lock_path = root.join("job.lock");

    // The caller's lock, on a descriptor that its children inherit.
    let held = File::create(&lock_path).unwrap();
    held.lock().unwrap();
    fcntl(&held, FcntlArg::F_SETFD(FdFlag::empty())).unwrap();

    let node = Running(instance(&root));
    let argv: Vec<OsString> = [CHILD, "relay", "run"].map(OsString::from).to_vec();
    process::start(&node.0, &argv, &Vec::new(), true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let state = SupervisorState::read(&node.0.state_path()).unwrap();
        if state.is_some_and(|s| s.status == SupervisedStatus::Online && s.pid.is_some()) {
            break;
        }
        assert!(Instant::now() < deadline, "the node did not come online");
        thread::sleep(Duration::from_millis(20));
    }

    // The caller's job ends: it closes its descriptor. The daemon and its node still run.
    drop(held);
    let again = OpenOptions::new().write(true).open(&lock_path).unwrap();
    assert!(
        again.try_lock().is_ok(),
        "the supervisor or its node still holds the caller's lock"
    );
    let row = process::status(&node.0).unwrap();
    assert_eq!(row.status, SupervisedStatus::Online);
}
