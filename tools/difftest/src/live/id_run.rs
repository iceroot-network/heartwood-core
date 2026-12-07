//! The live runs of the ID devnet, `id-a`, `id-b`, the flood arms `id-c` and `id-d`, the sentry
//! scenario run again (`id-e`) and the distribution run `id-dist`: which
//! scenarios each carries, how many rounds it runs, and the layout of the directory it writes.
//! Nothing here starts a process.
//!
//! NOT RUN IN THE BUILD. The runs are written and tested in their pure parts only; no devnet is
//! brought up from this code until the one ID devnet is approved.

use std::path::{Path, PathBuf};

use super::rules;

/// The result type of the live-run code: a message that names what went wrong and where.
pub type Res<T> = Result<T, String>;

/// A live run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunId {
    /// `id-a`: 2 rounds.
    IdA,
    /// `id-b`: 3 rounds, a named exception for the 5 % rule's two snapshots.
    IdB,
    /// `id-c`: the flood arm of S-ID-L17 with sentries (the L16 layout), a settle round and a
    /// flooded round; 3 rounds are the named exception.
    IdC,
    /// `id-d`: the flood arm of S-ID-L17 without sentries; the same rounds.
    IdD,
    /// `id-e`: S-ID-L16 run again alone, on the genesis the caller chooses.
    IdE,
    /// `id-dist`: 2 rounds on the distribution genesis (`GENESIS=distribution`), S-ID-L15 only.
    IdDist,
}

/// The genesis a run starts its chain from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Genesis {
    /// The development genesis `heartwood devnet init` builds from the public seed fixture.
    Development,
    /// The distribution genesis assembled from 53 operator-style request files.
    Distribution,
}

impl Genesis {
    /// The name as `make id-devnet-live GENESIS=` takes it.
    pub fn name(self) -> &'static str {
        match self {
            Genesis::Development => "development",
            Genesis::Distribution => "distribution",
        }
    }

    /// The genesis named `text`.
    pub fn parse(text: &str) -> Res<Genesis> {
        match text {
            "development" => Ok(Genesis::Development),
            "distribution" => Ok(Genesis::Distribution),
            other => Err(format!(
                "unknown genesis {other:?}: development or distribution"
            )),
        }
    }
}

impl RunId {
    /// The run's name as `make id-devnet-live RUN=` takes it.
    pub fn name(self) -> &'static str {
        match self {
            RunId::IdA => "id-a",
            RunId::IdB => "id-b",
            RunId::IdC => "id-c",
            RunId::IdD => "id-d",
            RunId::IdE => "id-e",
            RunId::IdDist => "id-dist",
        }
    }

    /// The genesis the run starts from: the distribution run's is the distribution genesis, the
    /// other runs' the development one. `id-e` (S-ID-L16 run again) is the run whose genesis the
    /// caller may choose with `--genesis`; the development genesis is its own.
    pub fn genesis(self) -> Genesis {
        match self {
            RunId::IdDist => Genesis::Distribution,
            RunId::IdA | RunId::IdB | RunId::IdC | RunId::IdD | RunId::IdE => Genesis::Development,
        }
    }

    /// The run named `text`.
    pub fn parse(text: &str) -> Res<RunId> {
        match text {
            "id-a" => Ok(RunId::IdA),
            "id-b" => Ok(RunId::IdB),
            "id-c" => Ok(RunId::IdC),
            "id-d" => Ok(RunId::IdD),
            "id-e" => Ok(RunId::IdE),
            "id-dist" => Ok(RunId::IdDist),
            other => Err(format!(
                "unknown run {other:?}: id-a, id-b, id-c, id-d, id-e or id-dist"
            )),
        }
    }

    /// The most rounds the run may take: 2 by default, 3 for `id-b` and for the two flood arms
    /// (the named exception when the first round's attestations through the sentries are not all
    /// in by its end).
    pub fn max_rounds(self) -> u32 {
        match self {
            RunId::IdA | RunId::IdE | RunId::IdDist => 2,
            RunId::IdB | RunId::IdC | RunId::IdD => 3,
        }
    }

    /// The rounds the run takes when the caller names none: the most for `id-b`, 2 for the rest.
    pub fn default_rounds(self) -> u32 {
        match self {
            RunId::IdB => 3,
            _ => 2,
        }
    }

    /// Whether the run is a flood arm of S-ID-L17.
    pub fn is_flood(self) -> bool {
        matches!(self, RunId::IdC | RunId::IdD)
    }

    /// The scenarios the run carries (their numbers), as the plan assigns them.
    pub fn assigned(self) -> &'static [u8] {
        match self {
            RunId::IdA => &[1, 2, 3, 4, 6, 7, 9, 10, 13, 14],
            RunId::IdB => &[5, 11, 12, 16],
            RunId::IdC | RunId::IdD => &[17],
            RunId::IdE => &[16],
            RunId::IdDist => &[15],
        }
    }
}

/// A live scenario, `S-ID-L01` to `S-ID-L17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScenarioId(pub u8);

impl ScenarioId {
    /// The scenario named `S-ID-L05`, `L05` or `5`.
    pub fn parse(text: &str) -> Res<ScenarioId> {
        let digits = text
            .trim()
            .trim_start_matches("S-ID-")
            .trim_start_matches('L');
        let number: u8 = digits
            .parse()
            .map_err(|_| format!("{text:?} is not a live scenario such as S-ID-L05"))?;
        match number {
            8 => {
                Err("S-ID-L08 belongs to ID-5 (SHARE_DECLARE and the terms in the node API)".into())
            }
            1..=17 => Ok(ScenarioId(number)),
            _ => Err(format!(
                "{text:?} is not a live scenario of S-ID-L01 to S-ID-L17"
            )),
        }
    }

    /// The label, `S-ID-L05`.
    pub fn label(self) -> String {
        format!("S-ID-L{:02}", self.0)
    }

    /// The rounds the scenario needs: 3 for the 5 % rule's two snapshots, else 2.
    pub fn min_rounds(self) -> u32 {
        if self.0 == 5 { 3 } else { 2 }
    }
}

/// The scenarios a list names: `S-ID-L01..L04,L06,L07` (a range from a number to a number, the
/// prefix optional on both ends), in ascending order and without repeats.
pub fn parse_scenarios(text: &str) -> Res<Vec<ScenarioId>> {
    let mut out: Vec<ScenarioId> = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once("..") {
            Some((from, to)) => {
                let (from, to) = (ScenarioId::parse(from)?, ScenarioId::parse(to)?);
                if from > to {
                    return Err(format!("{part:?} is a range that runs backwards"));
                }
                for n in from.0..=to.0 {
                    // A range passes over the numbers that belong elsewhere (L08).
                    if let Ok(id) = ScenarioId::parse(&n.to_string()) {
                        out.push(id);
                    }
                }
            }
            None => out.push(ScenarioId::parse(part)?),
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        return Err("no scenario named".into());
    }
    Ok(out)
}

/// What one run does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    /// The run.
    pub run: RunId,
    /// The nodes with a relay and a forger.
    pub nodes: u32,
    /// The validators of the chain.
    pub validators: u32,
    /// The rounds the run lasts.
    pub rounds: u32,
    /// The scenarios it carries.
    pub scenarios: Vec<ScenarioId>,
}

impl RunSpec {
    /// A run, refused when it is outside what the plan allows: 5 nodes, 53 validators, at most
    /// the run's rounds and at least what its scenarios need, and only the run's own scenarios.
    pub fn new(
        run: RunId,
        nodes: u32,
        validators: u32,
        rounds: u32,
        scenarios: Vec<ScenarioId>,
    ) -> Res<RunSpec> {
        if nodes != 5 {
            return Err(format!(
                "NODES is {nodes}: the devnet of the runs has 5 nodes"
            ));
        }
        if validators != 53 {
            return Err(format!(
                "VALIDATORS is {validators}: the devnet of the runs has 53 validators (split 11/11/11/10/10)"
            ));
        }
        if rounds > run.max_rounds() {
            return Err(format!(
                "{} runs at most {} rounds (a test network runs 2 by default; 3 is a named exception of id-b, id-c and id-d)",
                run.name(),
                run.max_rounds()
            ));
        }
        for id in &scenarios {
            if !run.assigned().contains(&id.0) {
                return Err(format!(
                    "{} is not a scenario of {}",
                    id.label(),
                    run.name()
                ));
            }
            if rounds < id.min_rounds() {
                return Err(format!(
                    "{} needs {} rounds, the run has {rounds}",
                    id.label(),
                    id.min_rounds()
                ));
            }
        }
        if scenarios.is_empty() {
            return Err("no scenario named".into());
        }
        Ok(RunSpec {
            run,
            nodes,
            validators,
            rounds,
            scenarios,
        })
    }

    /// The run with its default scenarios and rounds.
    pub fn standard(run: RunId) -> RunSpec {
        let scenarios = run.assigned().iter().map(|n| ScenarioId(*n)).collect();
        RunSpec {
            run,
            nodes: 5,
            validators: 53,
            rounds: run.default_rounds(),
            scenarios,
        }
    }

    /// Whether the run carries `id`.
    pub fn has(&self, id: u8) -> bool {
        self.scenarios.iter().any(|s| s.0 == id)
    }

    /// Whether the run lays its devnet out with a private relay behind two sentries (S-ID-L16,
    /// and the flood arm with sentries).
    pub fn sentry_layout(&self) -> bool {
        self.has(16) || self.run == RunId::IdC
    }

    /// The relay-only nodes the run adds: the two sentries of the sentry layout.
    pub fn sentry_relays(&self) -> u32 {
        if self.sentry_layout() { 2 } else { 0 }
    }

    /// The relay-only nodes the run adds after its validator nodes: the two sentries of the
    /// sentry layout, or, when the run carries S-ID-L11 without the sentry layout, the one relay
    /// node that the failover forger names as its fallback.
    pub fn relay_only_nodes(&self) -> u32 {
        match (self.sentry_relays(), self.has(11)) {
            (0, true) => 1,
            (n, _) => n,
        }
    }

    /// The node whose relay is the failover fallback of S-ID-L11's forger (node 2's): the last
    /// relay-only node, which hosts no validator, so its relay admits the key of any validator the
    /// round seats. Node 7 in the sentry layout, node 6 without it. `None` when the run does not
    /// carry S-ID-L11.
    pub fn failover_host(&self) -> Option<u32> {
        self.has(11).then(|| self.nodes + self.relay_only_nodes())
    }

    /// The seats of a round.
    pub fn seats(&self) -> u32 {
        self.validators
    }

    /// The height at which the run's last round ends.
    pub fn end_height(&self) -> u32 {
        rules::end_height(self.rounds, self.seats())
    }

    /// The seconds the chain takes to reach [`RunSpec::end_height`] with every slot filled.
    pub fn chain_seconds(&self) -> u64 {
        u64::from(self.end_height()) * rules::BLOCK_TIME
    }

    /// The seed that names the devnet's ceremony: the run's name.
    pub fn chain_seed(&self) -> String {
        self.run.name().to_owned()
    }

    /// The seed of the transactions of `scenario` (txgen uses a seed once: its accounts start at
    /// nonce 0).
    pub fn tx_seed(&self, scenario: ScenarioId, part: &str) -> String {
        format!(
            "{}-{}-{part}",
            self.run.name(),
            scenario.label().to_lowercase()
        )
    }
}

/// The name of the ceremony directory in a run directory, beside the devnet's.
pub const CEREMONY: &str = "ceremony";

/// The directory a run writes, under the results directory the caller gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDir(pub PathBuf);

impl RunDir {
    /// The directory of `run` under `results`.
    pub fn of(results: &Path, run: RunId) -> RunDir {
        RunDir(results.join(run.name()))
    }

    /// The devnet's root (`heartwood devnet --dir`).
    pub fn devnet(&self) -> PathBuf {
        self.0.join("devnet")
    }

    /// The run's description, written first.
    pub fn run_json(&self) -> PathBuf {
        self.0.join("run.json")
    }

    /// The report of every step that fired, one JSON line each.
    pub fn steps(&self) -> PathBuf {
        self.0.join("steps.jsonl")
    }

    /// The fault windows the run scheduled (kills, stops, the partition), one JSON line each.
    pub fn windows(&self) -> PathBuf {
        self.0.join("windows.jsonl")
    }

    /// The blocks read from node `k` at the end, one JSON line per height.
    pub fn chain(&self, k: u32) -> PathBuf {
        self.0.join("chains").join(format!("node{k}.jsonl"))
    }

    /// The directory the relay of node `k` writes its digest lines in
    /// (`HEARTWOOD_DIFFTEST_DIR`).
    pub fn digests(&self, k: u32) -> PathBuf {
        self.devnet().join(format!("node{k}")).join("difftest")
    }

    /// The directory of the distribution ceremony: the keys, the seeds and the request files
    /// (`GENESIS=distribution` only).
    pub fn ceremony(&self) -> PathBuf {
        self.0.join(CEREMONY)
    }

    /// The directory of the log files of node `k`.
    pub fn logs(&self, k: u32) -> PathBuf {
        self.devnet().join(format!("node{k}")).join("log")
    }

    /// The final record: one verdict line per scenario and the run-wide checks.
    pub fn record(&self) -> PathBuf {
        self.0.join("record.txt")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> Vec<u8> {
        parse_scenarios(text).unwrap().iter().map(|s| s.0).collect()
    }

    #[test]
    fn the_scenario_list_of_the_plan_parses() {
        assert_eq!(
            ids("S-ID-L01..L04,L06,L07,L09,L10,L13,L14"),
            vec![1, 2, 3, 4, 6, 7, 9, 10, 13, 14]
        );
        assert_eq!(ids("S-ID-L05,L11,L12,L16"), vec![5, 11, 12, 16]);
        assert_eq!(ids("L03,S-ID-L01,L03"), vec![1, 3]);
    }

    #[test]
    fn a_range_passes_over_the_scenario_that_belongs_to_another_stage() {
        assert_eq!(ids("S-ID-L07..L09"), vec![7, 9]);
    }

    #[test]
    fn the_scenarios_of_other_stages_and_bad_names_are_refused() {
        for bad in ["L08", "L18", "x", "L09..L01", ""] {
            assert!(parse_scenarios(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_distribution_scenario_belongs_to_the_distribution_run_alone() {
        let sc = |t: &str| parse_scenarios(t).unwrap();
        assert_eq!(ids("S-ID-L15"), vec![15]);
        let spec = RunSpec::new(RunId::IdDist, 5, 53, 2, sc("S-ID-L15")).unwrap();
        assert_eq!(spec.run.genesis(), Genesis::Distribution);
        assert_eq!((spec.rounds, spec.end_height()), (2, 106));
        assert_eq!(spec.sentry_relays(), 0);
        assert_eq!(RunSpec::standard(RunId::IdDist), spec);
        // No other run carries it, and it carries nothing else.
        for run in [RunId::IdA, RunId::IdB] {
            assert!(RunSpec::new(run, 5, 53, run.max_rounds(), sc("L15")).is_err());
            assert_eq!(run.genesis(), Genesis::Development);
        }
        assert!(RunSpec::new(RunId::IdDist, 5, 53, 2, sc("L01")).is_err());
        assert!(RunSpec::new(RunId::IdDist, 5, 53, 2, sc("L15,L01")).is_err());
        // 2 rounds, 5 nodes, 53 validators, as the plan says.
        assert!(RunSpec::new(RunId::IdDist, 5, 53, 3, sc("L15")).is_err());
        assert!(RunSpec::new(RunId::IdDist, 5, 53, 1, sc("L15")).is_err());
        assert!(RunSpec::new(RunId::IdDist, 4, 53, 2, sc("L15")).is_err());
        assert!(RunSpec::new(RunId::IdDist, 5, 52, 2, sc("L15")).is_err());
    }

    #[test]
    fn a_range_that_crosses_the_distribution_scenario_names_it_and_the_runs_refuse_it() {
        assert_eq!(ids("L14..L16"), vec![14, 15, 16]);
        assert!(RunSpec::new(RunId::IdB, 5, 53, 3, parse_scenarios("L14..L16").unwrap()).is_err());
    }

    #[test]
    fn a_genesis_and_a_run_are_named_and_read_back() {
        for genesis in [Genesis::Development, Genesis::Distribution] {
            assert_eq!(Genesis::parse(genesis.name()), Ok(genesis));
        }
        assert!(Genesis::parse("rehearsal").is_err());
        for run in [RunId::IdA, RunId::IdB, RunId::IdDist] {
            assert_eq!(RunId::parse(run.name()), Ok(run));
        }
        let dir = RunDir::of(Path::new("/results"), RunId::IdDist);
        assert_eq!(dir.ceremony(), Path::new("/results/id-dist/ceremony"));
        assert_eq!(dir.devnet().with_file_name(CEREMONY), dir.ceremony());
    }

    #[test]
    fn each_run_carries_the_scenarios_the_plan_assigns_it() {
        let a = RunSpec::standard(RunId::IdA);
        let b = RunSpec::standard(RunId::IdB);
        assert_eq!((a.rounds, a.end_height()), (2, 106));
        assert_eq!((b.rounds, b.end_height()), (3, 159));
        assert_eq!(a.sentry_relays(), 0);
        assert_eq!(b.sentry_relays(), 2);
        assert!(!a.has(8) && !b.has(8));
        let mut all: Vec<u8> = a
            .scenarios
            .iter()
            .chain(&b.scenarios)
            .map(|s| s.0)
            .collect();
        all.sort_unstable();
        assert_eq!(all, vec![1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 16]);
    }

    #[test]
    fn the_failover_relay_is_a_relay_only_node_after_the_validator_nodes_and_never_a_validator_node()
     {
        let b = RunSpec::standard(RunId::IdB);
        let a = RunSpec::standard(RunId::IdA);
        // With the sentries the failover relay is the second one, node 7 (the sentries are not
        // stopped or cut while the failover is read); without them the run adds one relay node.
        assert_eq!((b.relay_only_nodes(), b.failover_host()), (2, Some(7)));
        assert_eq!((a.relay_only_nodes(), a.failover_host()), (0, None));
        let only = |list: &str| {
            RunSpec::new(RunId::IdB, 5, 53, 3, parse_scenarios(list).unwrap()).unwrap()
        };
        let failover_alone = only("L11");
        assert_eq!(
            (
                failover_alone.relay_only_nodes(),
                failover_alone.failover_host()
            ),
            (1, Some(6))
        );
        let sentries_alone = only("L16");
        assert_eq!(
            (
                sentries_alone.relay_only_nodes(),
                sentries_alone.failover_host()
            ),
            (2, None)
        );
        for spec in [&a, &b, &failover_alone, &sentries_alone] {
            if let Some(host) = spec.failover_host() {
                assert!(host > spec.nodes, "{host} is a validator node");
                assert_ne!(host, 3);
                assert!(host <= spec.nodes + spec.relay_only_nodes());
            }
        }
    }

    #[test]
    fn the_flood_arms_and_the_rerun_are_runs_of_their_own() {
        assert_eq!(ids("L17"), vec![17]);
        assert_eq!(ids("L14..L17"), vec![14, 15, 16, 17]);
        for (name, run) in [
            ("id-c", RunId::IdC),
            ("id-d", RunId::IdD),
            ("id-e", RunId::IdE),
        ] {
            assert_eq!(RunId::parse(name).unwrap(), run);
            assert_eq!(run.name(), name);
        }
        let c = RunSpec::standard(RunId::IdC);
        let d = RunSpec::standard(RunId::IdD);
        let e = RunSpec::standard(RunId::IdE);
        assert_eq!(
            (c.rounds, c.end_height(), d.rounds, e.rounds),
            (2, 106, 2, 2)
        );
        assert_eq!(c.scenarios, vec![ScenarioId(17)]);
        assert_eq!(d.scenarios, vec![ScenarioId(17)]);
        assert_eq!(e.scenarios, vec![ScenarioId(16)]);
        // Sentry relays: the flood arm with sentries and the L16 re-run have them, the open arm not.
        assert_eq!(
            (c.sentry_relays(), d.sentry_relays(), e.sentry_relays()),
            (2, 0, 2)
        );
        assert!(RunId::IdC.is_flood() && RunId::IdD.is_flood());
        assert!(!RunId::IdE.is_flood() && !RunId::IdB.is_flood());
        // The named exception: 3 rounds for a flood arm, never more; the other runs keep their limits.
        let sc = |t: &str| parse_scenarios(t).unwrap();
        assert!(RunSpec::new(RunId::IdC, 5, 53, 3, sc("L17")).is_ok());
        assert!(RunSpec::new(RunId::IdD, 5, 53, 4, sc("L17")).is_err());
        assert!(RunSpec::new(RunId::IdE, 5, 53, 3, sc("L16")).is_err());
        assert!(
            RunSpec::new(RunId::IdD, 5, 53, 2, sc("L16")).is_err(),
            "L16 is not a flood scenario"
        );
        assert!(
            RunSpec::new(RunId::IdA, 5, 53, 2, sc("L17")).is_err(),
            "L17 is a flood scenario"
        );
        assert_eq!(
            RunSpec::standard(RunId::IdB).rounds,
            3,
            "id-b keeps its 3 rounds"
        );
    }

    #[test]
    fn a_run_outside_the_plans_limits_is_refused() {
        let sc = |t: &str| parse_scenarios(t).unwrap();
        assert!(RunSpec::new(RunId::IdA, 5, 53, 2, sc("L01")).is_ok());
        assert!(RunSpec::new(RunId::IdB, 5, 53, 3, sc("L05")).is_ok());
        assert!(
            RunSpec::new(RunId::IdA, 5, 53, 3, sc("L01")).is_err(),
            "3 rounds is id-b's"
        );
        assert!(
            RunSpec::new(RunId::IdB, 5, 53, 2, sc("L05")).is_err(),
            "L05 needs 3 rounds"
        );
        assert!(
            RunSpec::new(RunId::IdA, 5, 53, 2, sc("L05")).is_err(),
            "L05 is id-b's"
        );
        assert!(
            RunSpec::new(RunId::IdB, 5, 53, 3, sc("L01")).is_err(),
            "L01 is id-a's"
        );
        assert!(RunSpec::new(RunId::IdA, 4, 53, 2, sc("L01")).is_err());
        assert!(RunSpec::new(RunId::IdA, 5, 20, 2, sc("L01")).is_err());
    }

    #[test]
    fn a_run_directory_has_one_place_for_each_record() {
        let dir = RunDir::of(Path::new("/results"), RunId::IdB);
        assert_eq!(dir.devnet(), Path::new("/results/id-b/devnet"));
        assert_eq!(dir.chain(2), Path::new("/results/id-b/chains/node2.jsonl"));
        assert_eq!(
            dir.digests(3),
            Path::new("/results/id-b/devnet/node3/difftest")
        );
        assert_eq!(dir.logs(1), Path::new("/results/id-b/devnet/node1/log"));
    }

    #[test]
    fn the_transaction_seeds_differ_by_run_scenario_and_part() {
        let a = RunSpec::standard(RunId::IdA);
        let s = ScenarioId(2);
        assert_eq!(a.tx_seed(s, "wide"), "id-a-s-id-l02-wide");
        assert_ne!(a.tx_seed(s, "a"), a.tx_seed(s, "b"));
        assert_ne!(
            a.tx_seed(s, "a"),
            RunSpec::standard(RunId::IdB).tx_seed(s, "a")
        );
    }
}
