//! One token's roles on disk, as `start all` and `update` find them through
//! [`heartwood_cli::lifecycle::known_of`]: a state file for each role that ran, and the node locks a
//! running node holds (its own, and those of the roles it also locks: a running indexer holds its
//! relay's, a running core its relay's and its forger's), held by the test itself.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use heartwood_cli::lifecycle::{Known, known_of};
use heartwood_cli::seams::{Instance, Role, SupervisedStatus};
use heartwood_cli::supervisor::run_dir;
use heartwood_cli::supervisor::signals::take_lock;
use heartwood_cli::supervisor::state::SupervisorState;
use heartwood_kernel::paths::Paths;

/// The four roles of one token on the devnet, in a directory of their own.
pub struct Token {
    /// The relay, the forger, the core and the indexer.
    pub instances: Vec<Instance>,
    root: PathBuf,
    held: Vec<(PathBuf, File)>,
}

impl Drop for Token {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Token {
    /// The roles of `token`, in a fresh directory for `test` under the target's temporary directory.
    /// It carries the number of this process: `tools/test_update_plan.py` runs the test program
    /// several times at once, and each run clears its directory again and again.
    pub fn new(test: &str, token: &str) -> Token {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("cli-roles-on-disk")
            .join(format!("{test}-{}", std::process::id()));
        let paths = Paths {
            config: root.join("config"),
            data: root.join("data"),
            cache: root.join("cache"),
            log: root.join("log"),
            temp: root.join("temp"),
        };
        let instances = Role::ALL.map(|role| Instance {
            token: token.into(),
            network: "devnet".into(),
            role,
            paths: paths.clone(),
        });
        let token = Token {
            instances: instances.to_vec(),
            root,
            held: Vec::new(),
        };
        token.clear();
        token
    }

    /// Nothing on disk and no lock held: every role absent.
    pub fn clear(&self) {
        let _ = fs::remove_dir_all(&self.root);
        fs::create_dir_all(&self.root).unwrap();
        run_dir(&self.instances[0]).unwrap();
    }

    /// The instance of `role`.
    pub fn of(&self, role: Role) -> &Instance {
        self.instances.iter().find(|i| i.role == role).unwrap()
    }

    /// A state file of an earlier run of `role`, started at `at`; its last run ended `errored`
    /// unless `standing`.
    pub fn ran(&self, role: Role, at: i64, standing: bool) {
        let instance = self.of(role);
        let status = match standing {
            true => SupervisedStatus::Stopped,
            false => SupervisedStatus::Errored,
        };
        let state = SupervisorState {
            name: instance.name(),
            status,
            supervisor_pid: 1,
            pid: None,
            argv: Vec::new(),
            started_at_ms: Some(at),
            restarts: 0,
            unstable: 0,
            last_exit: None,
            version: "0.2.0".into(),
        };
        state.write(&instance.state_path()).unwrap();
    }

    /// `role` runs: the locks its node holds are held.
    pub fn runs(&mut self, role: Role) {
        for role in std::iter::once(role).chain(role.also_locks().iter().copied()) {
            let path = self.of(role).lock_path();
            if !self.held.iter().any(|(held, _)| *held == path) {
                let lock = take_lock(&path).unwrap().unwrap();
                self.held.push((path, lock));
            }
        }
    }

    /// Every lock let go of: no role runs.
    pub fn stop_all(&mut self) {
        self.held.clear();
    }

    /// The known roles, as a command reads them.
    pub fn known(&self) -> Vec<Known> {
        known_of(&self.instances).unwrap()
    }
}
