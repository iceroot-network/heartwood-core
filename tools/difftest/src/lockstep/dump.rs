//! A lockstep chain by slot with both engines' states written down at its round starts, for a
//! comparison by section of the digest (`difftest fin-lockstep dump`).
//!
//! The leader (the rules model) and the follower (the state machine) are wrapped; after every block
//! each side's state is read (`Bridge::dump`, `StateEngine::dump`: the payload of every section of
//! the digest and the inputs of a round start made on that state) and kept. A line is written for
//! the genesis state, for the block before each block that opens a round (the state that round start
//! is made on), for the block that opens it, and for the block at which the follower's digest
//! differs from the leader's. `dump_diff.py` reads the two files and names the first field that
//! differs. The follower may be run without its restarts at the round starts (`restart: false`), to
//! tell a difference of the rules from one of the records a store keeps.
//!
//! Harness code only: the engines judge and apply exactly as in `fin-lockstep run`; the wrappers
//! read their states and change nothing.

use std::cell::RefCell;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde_json::{Value, json};

use super::entry_keys::EntryKeys;
use super::fin_scenario::FinScenario;
use super::id::{
    AppliedBlock, Engine, Followed, Forged, InitAnswer, SlotAsk, StateEngine, StateProjection,
};
use super::slots::run_slots;
use crate::n1::Res;
use crate::n1::bridge::Bridge;
use crate::n1::ids::GenesisBuild;

/// The lines of one side: the last state read and the file the kept ones go to.
struct Sink {
    file: File,
    side: &'static str,
    previous: Option<Value>,
    written: Option<u32>,
}

impl Sink {
    fn create(path: &Path, side: &'static str) -> Res<Sink> {
        Ok(Sink {
            file: File::create(path).map_err(|e| format!("{}: {e}", path.display()))?,
            side,
            previous: None,
            written: None,
        })
    }

    fn write(&mut self, mut line: Value, why: &str) -> Res<()> {
        let height = line["height"].as_u64().and_then(|h| u32::try_from(h).ok());
        if height.is_some() && height == self.written {
            return Ok(());
        }
        line["side"] = json!(self.side);
        line["why"] = json!(why);
        writeln!(self.file, "{line}").map_err(|e| format!("dump: {e}"))?;
        self.written = height;
        Ok(())
    }

    /// Keep the state after a block: a block that opens a round (its round is past the one before it)
    /// or one that `failed` writes the state before it and its own.
    fn after_block(&mut self, now: Value, failed: bool) -> Res<()> {
        let opens = match &self.previous {
            Some(before) => now["round"].as_u64() > before["round"].as_u64(),
            None => false,
        };
        if opens || failed {
            if let Some(before) = self.previous.take() {
                self.write(before, "before")?;
            }
            self.write(now.clone(), if failed { "differs" } else { "opens" })?;
        }
        self.previous = Some(now);
        Ok(())
    }

    fn after_init(&mut self, now: Value) -> Res<()> {
        self.write(now.clone(), "genesis")?;
        self.previous = Some(now);
        Ok(())
    }

    /// Write the last state kept, if it is not written yet: the leader's state after the block at which
    /// the run stopped, or after the tip.
    fn finish(&mut self) -> Res<()> {
        if let Some(last) = self.previous.take() {
            self.write(last, "last")?;
        }
        Ok(())
    }
}

type Shared = Rc<RefCell<Sink>>;

/// The rules model as the leader, read after every block it applies.
struct DumpLeader {
    inner: Bridge,
    sink: Shared,
}

impl Engine for DumpLeader {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn entry_keys(&self) -> Option<&EntryKeys> {
        self.inner.entry_keys()
    }

    fn init(&mut self, genesis: &GenesisBuild, validators: u32) -> Res<InitAnswer> {
        let answer = self.inner.init(genesis, validators)?;
        let now = self.inner.dump()?;
        self.sink.borrow_mut().after_init(now)?;
        Ok(answer)
    }

    fn forge(&mut self, txs: &[Vec<u8>], down: &[[u8; 32]]) -> Res<Forged> {
        self.inner.forge(txs, down)
    }

    fn forge_slot(&mut self, ask: &SlotAsk<'_>) -> Res<Forged> {
        self.inner.forge_slot(ask)
    }

    fn apply(&mut self, signature: &[u8]) -> Res<AppliedBlock> {
        let applied = self.inner.apply(signature)?;
        let now = self.inner.dump()?;
        self.sink.borrow_mut().after_block(now, false)?;
        Ok(applied)
    }

    fn project(&mut self, accounts: &[[u8; 32]]) -> Res<StateProjection> {
        self.inner.project(accounts)
    }

    fn revert(&mut self, blocks: u32) -> Res<String> {
        self.inner.revert(blocks)
    }
}

/// The state machine as the follower, read after every block it follows (also after one whose
/// digest differs: the state is the one the block made).
struct DumpFollower {
    inner: StateEngine,
    sink: Shared,
    restart: bool,
}

impl Engine for DumpFollower {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn init(&mut self, genesis: &GenesisBuild, validators: u32) -> Res<InitAnswer> {
        let answer = self.inner.init(genesis, validators)?;
        let now = self.inner.dump()?;
        self.sink.borrow_mut().after_init(now)?;
        Ok(answer)
    }

    fn forge(&mut self, txs: &[Vec<u8>], down: &[[u8; 32]]) -> Res<Forged> {
        self.inner.forge(txs, down)
    }

    fn apply(&mut self, signature: &[u8]) -> Res<AppliedBlock> {
        self.inner.apply(signature)
    }

    fn project(&mut self, accounts: &[[u8; 32]]) -> Res<StateProjection> {
        self.inner.project(accounts)
    }

    fn revert(&mut self, blocks: u32) -> Res<String> {
        self.inner.revert(blocks)
    }

    fn follows(&self) -> bool {
        true
    }

    fn follow(&mut self, block: &Followed) -> Res<String> {
        let result = self.inner.follow(block);
        // a block the state machine refused leaves the state of its parent: nothing new to read
        let refused = result
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("refuses the block") || e.contains("does not decode"));
        if !refused {
            let now = self.inner.dump()?;
            self.sink.borrow_mut().after_block(now, result.is_err())?;
        }
        result
    }

    fn restart(&mut self) -> Res<bool> {
        if self.restart {
            self.inner.restart()
        } else {
            Ok(false)
        }
    }

    fn replayed_blocks(&self) -> u64 {
        self.inner.replayed_blocks()
    }

    fn entry_keys(&self) -> Option<&EntryKeys> {
        self.inner.entry_keys()
    }
}

/// What a dump run made.
#[derive(Debug, Clone)]
pub struct Dumped {
    /// The model's lines.
    pub model: PathBuf,
    /// The state machine's lines.
    pub state: PathBuf,
    /// The blocks of the chain when both engines agreed to its end, or the error that stopped it.
    pub outcome: Result<usize, String>,
}

/// Run the chain of `s` with both engines read at its round starts; the lines go to
/// `out/<id>.model.jsonl` and `out/<id>.state.jsonl`. `restart` keeps the follower's restarts at the
/// round starts (as `fin-lockstep run` does) or leaves them out.
pub fn run_dump(s: &FinScenario, out: &Path, restart: bool) -> Res<Dumped> {
    if s.leader != super::fin_scenario::Leader::Idref {
        return Err(format!(
            "{}: a dump sets the rules model beside the state machine; this chain is led by the state machine, and the reference judges it",
            s.id
        ));
    }
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let model = out.join(format!("{}.model.jsonl", s.id));
    let state = out.join(format!("{}.state.jsonl", s.id));
    let leader: Shared = Rc::new(RefCell::new(Sink::create(&model, "model")?));
    let follower: Shared = Rc::new(RefCell::new(Sink::create(&state, "state")?));
    let mut engines: Vec<Box<dyn Engine>> = vec![
        Box::new(DumpLeader {
            inner: Bridge::start_by_slot_with(&s.milestone)?,
            sink: Rc::clone(&leader),
        }),
        Box::new(DumpFollower {
            inner: StateEngine::by_slot_with(&s.milestone),
            sink: Rc::clone(&follower),
            restart,
        }),
    ];
    let outcome = run_slots(&mut engines, &s.plan).map(|run| run.blocks.len());
    // the leader applied the block at which a run stops before the follower was handed it
    leader.borrow_mut().finish()?;
    follower.borrow_mut().finish()?;
    Ok(Dumped {
        model,
        state,
        outcome,
    })
}
