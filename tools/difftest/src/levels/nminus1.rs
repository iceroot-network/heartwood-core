//! The N-1 comparison of the asset stage (`make nminus1`): this build against the previous release
//! on chains that cross an activation.
//!
//! The previous release is a required parameter, a commit, and the run prints it. A dry run may
//! name a commit that is not a release yet; it says so (`--provisional`) and its record carries the
//! word. A gate run names the commit of the previous release and is not provisional.
//!
//! What exists today is the entry of the command: it takes the parameter and says what the run
//! waits for. The chains that cross an activation are built with keys from the key pool between
//! the harness and the model, and a gate run needs the previous release named; both are tokens of
//! `ac_vectors::have` that are off, so the command reports NOT RUNNABLE and never passes.

use crate::ac_vectors::have;

/// What a run of the comparison was asked and what it waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The commit of the previous release.
    pub prev: String,
    /// Whether the caller says the commit is a stand-in for a release that is not named yet.
    pub provisional: bool,
    /// The tokens the run needs that are off.
    pub waiting: Vec<&'static str>,
}

/// The file naming the previous finality release commit, read at run time from `FIN_REL_FILE`.
pub fn release_files() -> Vec<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("FIN_REL_FILE") {
        return vec![path.into()];
    }
    Vec::new()
}

/// The commit those files name: the first word of the first file that has one that is 40 lowercase
/// hexadecimal digits; `None` while none does (the integrator has not written it).
pub fn release_commit() -> Option<String> {
    release_files().iter().find_map(|path| commit_in(path))
}

/// The first word of `path` that is 40 lowercase hexadecimal digits.
pub fn commit_in(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.split_whitespace()
        .find(|word| {
            word.len() == 40
                && word
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .map(str::to_owned)
}

/// The plan of a run against the commit `prev`, or against the commit of FIN's release when none is
/// named. A text that is not 7 to 40 lowercase hexadecimal digits is refused: the comparison never guesses
/// its other side. With no commit named and none in the release file the plan waits for the token
/// `prev-release`, and for that one only.
pub fn plan(prev: Option<&str>, provisional: bool) -> Result<Plan, String> {
    plan_in(prev, provisional, release_commit())
}

/// [`plan`] with the commit of the release file given (what a test passes in place of the file).
pub fn plan_in(
    prev: Option<&str>,
    provisional: bool,
    release: Option<String>,
) -> Result<Plan, String> {
    let named = prev.map(str::trim).filter(|prev| !prev.is_empty());
    if let Some(prev) = named {
        let digits = prev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !(7..=40).contains(&prev.len()) || !digits {
            return Err(format!(
                "{prev:?} is not a commit: 7 to 40 lowercase hexadecimal digits"
            ));
        }
    }
    let prev = named.map(str::to_owned).or(release);
    let mut waiting: Vec<&'static str> = vec!["key-pool"]
        .into_iter()
        .filter(|token| !have::on(token))
        .collect();
    if prev.is_none() {
        waiting.push("prev-release");
    }
    Ok(Plan {
        prev: prev.unwrap_or_default(),
        provisional,
        waiting,
    })
}

impl Plan {
    /// Whether the run may start: nothing it needs is off.
    pub fn runnable(&self) -> bool {
        self.waiting.is_empty()
    }

    /// The plan as text: the commit, with the word of a dry run, and what the run waits for.
    pub fn render(&self) -> String {
        let mut out = format!(
            "ac-n1: PREV {}{}\n",
            if self.prev.is_empty() {
                "(not named)"
            } else {
                &self.prev
            },
            if self.provisional {
                " (provisional: a dry run; a gate run names the commit of the previous release)"
            } else {
                ""
            }
        );
        for token in &self.waiting {
            let stands_for = (have::TOKENS.iter().find(|t| t.name == *token))
                .map_or("", |token| token.stands_for);
            let stands_for = if *token == "prev-release" {
                "the commit of FIN's release: PREV=<commit>, or the integrator's FIN-REL.txt, which is not written yet"
            } else {
                stands_for
            };
            out.push_str(&format!(
                "NOT RUNNABLE: token {token} is off ({stands_for})\n"
            ));
        }
        out
    }
}

/// The chains the gate asks for: 50 without asset operations.
pub const CHAINS: usize = 50;

/// How many of them cross the activation height.
pub const CROSSING: usize = 10;

/// How many of the crossing chains put the entry's height at a block that opens no round (one of
/// them by a missed slot), so that the effective block is a later one.
pub const MIN_OFF_ROUND: usize = 3;

/// The non-asset transactions whose pool verdicts both releases must give alike.
pub const POOL_SAMPLES: usize = 1_000;

/// What one chain showed on both releases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainResult {
    /// The chain's name.
    pub id: String,
    /// Whether it crosses the activation height.
    pub crossing: bool,
    /// The state digest after each height, on the previous release (index 0 is height 1).
    pub previous: Vec<String>,
    /// The same on this release.
    pub current: Vec<String>,
    /// The height of the milestone entry, for a crossing chain.
    pub entry_height: Option<u32>,
    /// The block at which the entry took effect, read from the chain with
    /// [`crate::activation::effective_block`], for a crossing chain.
    pub effective_block: Option<u32>,
    /// Whether the block at the entry's height opens a round (a crossing chain).
    pub entry_opens_round: Option<bool>,
    /// Each pool answer to a transaction of a type the release adds, from the entry's height to
    /// the effective block: the height, the previous release's code and this release's.
    pub new_type_refusals: Vec<(u32, String, String)>,
}

/// The pool's verdict on one non-asset transaction on each release (`ok` or a code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSample {
    /// The previous release's verdict.
    pub previous: String,
    /// This release's.
    pub current: String,
}

/// What the gate says about a set of chains and pool samples: one text per defect, none when it
/// passes. The digests of a non-crossing chain are equal at every height; those of a crossing
/// chain below its effective block; a crossing chain records its entry height and effective
/// block, at least [`MIN_OFF_ROUND`] of them put the entry at a block that opens no round, and
/// both releases refuse every new type with one pool code from the entry's height up to the
/// effective block.
pub fn judge(chains: &[ChainResult], pool: &[PoolSample]) -> Vec<String> {
    let mut out = judge_chains(chains);
    out.extend(judge_pool(pool));
    out
}

/// The part of [`judge`] that reads the chains: how many, the digests, the crossings and their entries.
pub fn judge_chains(chains: &[ChainResult]) -> Vec<String> {
    let mut out = Vec::new();
    if chains.len() != CHAINS {
        out.push(format!("{} chains, {CHAINS} are required", chains.len()));
    }
    let crossing = chains.iter().filter(|chain| chain.crossing).count();
    if crossing != CROSSING {
        out.push(format!(
            "{crossing} crossing chains, {CROSSING} are required"
        ));
    }
    for chain in chains {
        if chain.previous.len() != chain.current.len() || chain.previous.is_empty() {
            out.push(format!(
                "{}: {} heights on the previous release, {} on this one",
                chain.id,
                chain.previous.len(),
                chain.current.len()
            ));
            continue;
        }
        let compared = if chain.crossing {
            let (Some(entry), Some(effective), Some(_)) = (
                chain.entry_height,
                chain.effective_block,
                chain.entry_opens_round,
            ) else {
                out.push(format!(
                    "{}: a crossing chain records no entry height, effective block and round fact",
                    chain.id
                ));
                continue;
            };
            if effective < entry {
                out.push(format!(
                    "{}: effective block {effective} is below the entry {entry}",
                    chain.id
                ));
            }
            usize::try_from(effective.saturating_sub(1)).unwrap_or(usize::MAX)
        } else {
            chain.previous.len()
        };
        let compared = compared.min(chain.previous.len());
        if let Some(at) = (0..compared).find(|at| chain.previous[*at] != chain.current[*at]) {
            out.push(format!(
                "{}: the digests differ at height {}",
                chain.id,
                at + 1
            ));
        }
        for (height, before, after) in &chain.new_type_refusals {
            let inside = chain
                .entry_height
                .zip(chain.effective_block)
                .is_some_and(|(entry, effective)| (entry..effective.max(entry)).contains(height));
            if !inside {
                out.push(format!(
                    "{}: a refusal at height {height} is outside the entry's blocks",
                    chain.id
                ));
            } else if before.is_empty() || before == "ok" || before != after {
                out.push(format!(
                    "{}: height {height}: the pool answered {before:?} before and {after:?} now",
                    chain.id
                ));
            }
        }
    }
    let off_round = chains
        .iter()
        .filter(|chain| chain.crossing && chain.entry_opens_round == Some(false))
        .count();
    if off_round < MIN_OFF_ROUND {
        out.push(format!(
            "{off_round} crossing chains put the entry at a block that opens no round, {MIN_OFF_ROUND} are required"
        ));
    }
    out
}

/// The part of [`judge`] that reads the pool's verdicts on the non-asset transactions.
pub fn judge_pool(pool: &[PoolSample]) -> Vec<String> {
    let mut out = Vec::new();
    if pool.len() < POOL_SAMPLES {
        out.push(format!(
            "{} pool samples, {POOL_SAMPLES} are required",
            pool.len()
        ));
    }
    if let Some(at) = pool
        .iter()
        .position(|sample| sample.previous != sample.current)
    {
        out.push(format!(
            "pool sample {at}: {:?} before, {:?} now",
            pool[at].previous, pool[at].current
        ));
    }
    out
}

/// The entry height and effective block of every crossing chain, one line each.
pub fn render_crossings(chains: &[ChainResult]) -> String {
    let mut out = String::new();
    for chain in chains.iter().filter(|chain| chain.crossing) {
        out.push_str(&format!(
            "  {}: entry height {:?}, effective block {:?}, entry opens a round {:?}\n",
            chain.id, chain.entry_height, chain.effective_block, chain.entry_opens_round
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_previous_release_is_a_commit_named_or_read_from_the_release_file() {
        for text in ["HEAD", "abc", "0123456g", "ABCDEF01"] {
            assert!(plan_in(Some(text), true, None).is_err(), "{text}");
        }
        let named = plan_in(Some("0123abcd"), true, None).expect("a commit");
        assert_eq!((named.prev.as_str(), named.provisional), ("0123abcd", true));
        assert!(
            named
                .render()
                .starts_with("ac-n1: PREV 0123abcd (provisional")
        );
        // Named on the command line, the commit wins over the file's.
        let both = plan_in(Some("0123abcd"), false, Some("f".repeat(40))).expect("a commit");
        assert_eq!(both.prev, "0123abcd");
        let from_file = plan_in(Some("  "), false, Some("f".repeat(40))).expect("the file's");
        assert_eq!(from_file.prev, "f".repeat(40));
        assert!(from_file.runnable(), "{:?}", from_file.waiting);
    }

    #[test]
    fn without_a_commit_or_a_release_file_the_comparison_waits_for_that_token_only() {
        let plan = plan_in(None, false, None).expect("a plan that waits");
        assert_eq!(plan.waiting, ["prev-release"]);
        assert!(!plan.runnable());
        let text = plan.render();
        assert!(!text.contains("provisional"), "{text}");
        assert!(
            text.contains("NOT RUNNABLE: token prev-release is off"),
            "{text}"
        );
        assert!(text.contains("FIN-REL.txt"), "{text}");
    }

    #[test]
    fn the_release_file_is_read_at_run_time_and_its_first_forty_digit_word_is_the_commit() {
        let dir = crate::scratch::ScratchDir::new("ac-n1-release").expect("a scratch directory");
        let file = dir.path().join("FIN-REL.txt");
        std::fs::write(
            &file,
            "the head after M7:\n0123456789abcdef0123456789abcdef01234567 (merge)\n",
        )
        .expect("a file");
        let found = commit_in(&file);
        assert_eq!(
            found.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        std::fs::write(&file, "not yet\n").expect("a file");
        assert_eq!(commit_in(&file), None);
        assert_eq!(commit_in(&dir.path().join("absent")), None);
    }

    fn chain(id: usize, crossing: bool, off_round: bool) -> ChainResult {
        let digests = |tail: &str| {
            (1..=12)
                .map(|h| format!("{h:02}{tail}"))
                .collect::<Vec<_>>()
        };
        let mut chain = ChainResult {
            id: format!("c{id}"),
            crossing,
            previous: digests("a"),
            current: digests("a"),
            ..ChainResult::default()
        };
        if crossing {
            let (entry, effective) = if off_round { (6, 8) } else { (6, 6) };
            chain.entry_height = Some(entry);
            chain.effective_block = Some(effective);
            chain.entry_opens_round = Some(!off_round);
            // From the effective block on the releases differ: the new rules are in force.
            for current in &mut chain.current[effective as usize - 1..12] {
                current.push('x');
            }
        }
        chain
    }

    fn gate_set() -> (Vec<ChainResult>, Vec<PoolSample>) {
        let mut chains: Vec<ChainResult> = (0..CHAINS - CROSSING)
            .map(|i| chain(i, false, false))
            .collect();
        chains.extend((0..CROSSING).map(|i| chain(100 + i, true, i < MIN_OFF_ROUND)));
        let same = PoolSample {
            previous: "ok".into(),
            current: "ok".into(),
        };
        (chains, vec![same; POOL_SAMPLES])
    }

    #[test]
    fn a_complete_set_with_equal_digests_below_the_effective_block_passes() {
        let (chains, pool) = gate_set();
        assert_eq!(judge(&chains, &pool), Vec::<String>::new());
        assert_eq!(render_crossings(&chains).lines().count(), CROSSING);
    }

    #[test]
    fn a_digest_that_differs_below_the_effective_block_or_anywhere_on_a_plain_chain_fails() {
        let (mut chains, pool) = gate_set();
        chains[0].current[3].push('!');
        chains[CHAINS - 1].current[2].push('!');
        let found = judge(&chains, &pool);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].starts_with("c0: the digests differ at height 4"),
            "{found:?}"
        );
        assert!(found[1].contains("differ at height 3"), "{found:?}");
    }

    #[test]
    fn too_few_chains_crossings_off_round_entries_or_pool_samples_fail() {
        let (mut chains, mut pool) = gate_set();
        chains.pop();
        pool.pop();
        let found = judge(&chains, &pool);
        assert!(
            found.iter().any(|f| f.starts_with("49 chains")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with("9 crossing chains")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with("999 pool samples")),
            "{found:?}"
        );
        let (mut chains, pool) = gate_set();
        for chain in chains.iter_mut().filter(|c| c.crossing) {
            chain.entry_opens_round = Some(true);
        }
        assert!(
            judge(&chains, &pool)
                .iter()
                .any(|f| f.contains("0 crossing chains put the entry"))
        );
    }

    #[test]
    fn the_new_types_are_refused_with_one_code_between_the_entry_and_the_effective_block() {
        let (mut chains, pool) = gate_set();
        let crossing = CHAINS - 1;
        chains[CHAINS - CROSSING].new_type_refusals =
            vec![(6, "reserved_type".into(), "reserved_type".into())];
        assert!(judge(&chains, &pool).is_empty());
        chains[CHAINS - CROSSING].new_type_refusals.push((
            7,
            "reserved_type".into(),
            "bad_nonce".into(),
        ));
        chains[crossing].new_type_refusals =
            vec![(2, "reserved_type".into(), "reserved_type".into())];
        let found = judge(&chains, &pool);
        assert!(
            found
                .iter()
                .any(|f| f.contains("height 7: the pool answered")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|f| f.contains("outside the entry's blocks")),
            "{found:?}"
        );
    }

    #[test]
    fn a_pool_verdict_that_differs_fails_and_a_crossing_chain_must_record_its_entry() {
        let (mut chains, mut pool) = gate_set();
        pool[10].current = "bad_nonce".into();
        assert!(
            judge(&chains, &pool)
                .iter()
                .any(|f| f.starts_with("pool sample 10"))
        );
        chains[CHAINS - 1].entry_height = None;
        assert!(
            judge(&chains, &gate_set().1)
                .iter()
                .any(|f| f.contains("records no entry height"))
        );
    }
}
