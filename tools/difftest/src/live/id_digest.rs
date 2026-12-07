//! The digest lines of the relays of a run and their comparison.
//!
//! A relay built with the harness's seam writes one line per applied, reverted and restarted state
//! in its `HEARTWOOD_DIFFTEST_DIR`, one file per start (`digest-0001.jsonl`, ...), each line whole.
//! The line is the contract between the relay's harness module and this reader (the relay's
//! writer is `core/src/harness.rs`, which names the directory variable only so far; a writer must
//! produce exactly this):
//!
//! ```json
//! {"step":"apply","h":54,"id":"<block id, 64 hex>","csd":"<CSD-2 height digest, 64 hex>",
//!  "chain":"<CSD-2 chain digest, 64 hex>","issued":"<ROOT issued>","burned":"<ROOT burned>",
//!  "hosted":"<ROOT hosted>"}
//! ```
//!
//! `step` is `apply` (a block applied at `h`), `reapply` (a block applied at or below a height the
//! relay applied before in the same start: the blocks of the other side after a fork switch, or
//! after a revert), `revert` (the state the node went back to), `restart` (the state a start
//! restored) or `genesis` (the state of the genesis block). The amounts are decimal strings.
//!
//! A kill leaves at most a last line without its newline in the file of that start; it is dropped
//! and reported. The checks: equal CSD-2 and chain digest on every node at every height of the
//! final chain, the conservation rule on every line, and the sequence of each start.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;

use super::run::Res;

/// One line of a node's digest files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestLine {
    /// The start of the relay the line belongs to (from 1).
    pub start: u32,
    /// The line's position in its file (from 1).
    pub line: usize,
    /// The step.
    pub step: String,
    /// The height.
    pub height: u32,
    /// The block id.
    pub id: String,
    /// The CSD-2 height digest.
    pub csd: String,
    /// The CSD-2 chain digest.
    pub chain: String,
    /// ROOT issued.
    pub issued: Option<u128>,
    /// ROOT burned.
    pub burned: Option<u128>,
    /// ROOT hosted.
    pub hosted: Option<u128>,
}

impl DigestLine {
    /// Whether the line is a block applied (`apply` or `reapply`).
    pub fn is_applied(&self) -> bool {
        self.step == "apply" || self.step == "reapply"
    }

    fn render(&self) -> String {
        format!(
            "start {} line {} ({} at {})",
            self.start, self.line, self.step, self.height
        )
    }
}

/// A node's digest lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeDigests {
    /// The node.
    pub node: u32,
    /// Every line, by start and position.
    pub lines: Vec<DigestLine>,
    /// The torn last lines dropped, as `(start, line)`.
    pub torn: Vec<(u32, usize)>,
}

/// The lines of the files `(start, text)` of node `node`.
pub fn parse_files(node: u32, files: &[(u32, String)]) -> Res<NodeDigests> {
    let mut out = NodeDigests {
        node,
        ..NodeDigests::default()
    };
    for (start, text) in files {
        let chunks: Vec<&str> = text.split_inclusive('\n').collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let line = i + 1;
            if !chunk.ends_with('\n') {
                out.torn.push((*start, line));
                continue;
            }
            let value: Value = serde_json::from_str(chunk.trim_end())
                .map_err(|e| format!("node {node} start {start} line {line}: {e}"))?;
            out.lines.push(line_of(*start, line, &value, node)?);
        }
    }
    Ok(out)
}

fn line_of(start: u32, line: usize, v: &Value, node: u32) -> Res<DigestLine> {
    let text = |key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("node {node} start {start} line {line}: no {key}"))
    };
    let amount = |key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .and_then(|t| t.parse().ok())
    };
    let height = v
        .get("h")
        .and_then(Value::as_u64)
        .and_then(|h| u32::try_from(h).ok())
        .ok_or_else(|| format!("node {node} start {start} line {line}: no h"))?;
    Ok(DigestLine {
        start,
        line,
        step: text("step")?,
        height,
        id: text("id")?,
        csd: text("csd")?,
        chain: text("chain")?,
        issued: amount("issued"),
        burned: amount("burned"),
        hosted: amount("hosted"),
    })
}

/// The digest files of `dir` for node `node`, read in start order.
pub fn read_node(dir: &Path, node: u32) -> Res<NodeDigests> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(NodeDigests {
            node,
            ..NodeDigests::default()
        });
    };
    let mut files: Vec<(u32, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(number) = name
            .strip_prefix("digest-")
            .and_then(|n| n.strip_suffix(".jsonl"))
        else {
            continue;
        };
        let Ok(start) = number.parse::<u32>() else {
            continue;
        };
        let text = fs::read_to_string(entry.path())
            .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        files.push((start, text));
    }
    files.sort_by_key(|(start, _)| *start);
    parse_files(node, &files)
}

/// The last applied line of each height, which is the node's final chain.
pub fn final_chain(node: &NodeDigests) -> BTreeMap<u32, &DigestLine> {
    let mut out = BTreeMap::new();
    for line in node.lines.iter().filter(|l| l.is_applied()) {
        out.insert(line.height, line);
    }
    out
}

/// Equal block id, CSD-2 height digest and chain digest on every node at every height up to the
/// lowest tip. Problems are named by height and node.
pub fn compare(nodes: &[NodeDigests]) -> Vec<String> {
    let chains: Vec<(u32, BTreeMap<u32, &DigestLine>)> =
        nodes.iter().map(|n| (n.node, final_chain(n))).collect();
    let mut problems = Vec::new();
    let Some(low) = chains
        .iter()
        .filter_map(|(_, c)| c.keys().next_back().copied())
        .min()
    else {
        return vec!["no node wrote a digest line".to_owned()];
    };
    for height in 2..=low {
        let mut seen: Option<(u32, &DigestLine)> = None;
        for (node, chain) in &chains {
            let Some(line) = chain.get(&height) else {
                problems.push(format!("node {node} has no digest line at height {height}"));
                continue;
            };
            match seen {
                None => seen = Some((*node, line)),
                Some((first, base)) => {
                    for (what, a, b) in [
                        ("block id", &base.id, &line.id),
                        ("CSD-2 height digest", &base.csd, &line.csd),
                        ("CSD-2 chain digest", &base.chain, &line.chain),
                    ] {
                        if a != b {
                            problems.push(format!(
                                "height {height}: {what} of node {node} differs from node {first}'s"
                            ));
                        }
                    }
                }
            }
        }
    }
    problems
}

/// The conservation rule on every line that carries the counters: `hosted = issued − burned`.
pub fn conservation(node: &NodeDigests) -> Vec<String> {
    node.lines
        .iter()
        .filter_map(|l| match (l.issued, l.burned, l.hosted) {
            (Some(i), Some(b), Some(h)) if i.checked_sub(b) != Some(h) => Some(format!(
                "node {}: {} holds {h} where issued {i} minus burned {b} is {:?}",
                node.node,
                l.render(),
                i.checked_sub(b)
            )),
            (None, _, _) | (_, None, _) | (_, _, None) => Some(format!(
                "node {}: {} carries no supply counters",
                node.node,
                l.render()
            )),
            _ => None,
        })
        .collect()
}

/// The sequence of each start: it opens with the state it started from (`restart` or `genesis`;
/// a first start on an empty store may open with the apply of height 2), and an `apply` follows the
/// line before it by one height.
pub fn sequence(node: &NodeDigests) -> Vec<String> {
    let mut problems = Vec::new();
    let mut starts: BTreeMap<u32, Vec<&DigestLine>> = BTreeMap::new();
    for line in &node.lines {
        starts.entry(line.start).or_default().push(line);
    }
    for (start, lines) in starts {
        let mut previous: Option<u32> = None;
        for (i, line) in lines.iter().enumerate() {
            match (i, line.step.as_str()) {
                (0, "restart" | "genesis") => {}
                (0, "apply") if start == 1 && line.height == 2 => {}
                (0, _) => problems.push(format!(
                    "node {}: start {start} opens with {} instead of the state it started from",
                    node.node,
                    line.render()
                )),
                _ => {}
            }
            match line.step.as_str() {
                "apply" => {
                    if let Some(p) = previous.filter(|p| line.height != p + 1) {
                        problems.push(format!(
                            "node {}: {} follows height {p}",
                            node.node,
                            line.render()
                        ));
                    }
                }
                "reapply" if previous.is_some_and(|p| line.height > p + 1) => {
                    problems.push(format!(
                        "node {}: {} skips ahead of height {:?}",
                        node.node,
                        line.render(),
                        previous
                    ));
                }
                _ => {}
            }
            previous = Some(line.height);
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(step: &str, h: u32, id: &str, csd: &str) -> String {
        format!(
            "{{\"step\":\"{step}\",\"h\":{h},\"id\":\"{id}\",\"csd\":\"{csd}\",\"chain\":\"c{csd}\",\
             \"issued\":\"{}\",\"burned\":\"4\",\"hosted\":\"{}\"}}\n",
            100 + u128::from(h),
            96 + u128::from(h)
        )
    }

    fn node(k: u32, csd2: &str) -> NodeDigests {
        let text = [
            line("genesis", 1, "i1", "d1"),
            line("apply", 2, "i2", "d2"),
            line("apply", 3, "i3", csd2),
        ]
        .concat();
        parse_files(k, &[(1, text)]).unwrap()
    }

    #[test]
    fn equal_nodes_compare_clean_and_a_difference_names_the_height_and_node() {
        let a = node(1, "d3");
        assert!(compare(&[a.clone(), node(2, "d3")]).is_empty());
        let problems = compare(&[a, node(2, "dX")]);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("height 3") && problems[0].contains("node 2"));
    }

    #[test]
    fn the_final_chain_is_the_last_applied_line_of_each_height() {
        let text = [
            line("genesis", 1, "i1", "d1"),
            line("apply", 2, "i2", "d2"),
            line("apply", 3, "x3", "dx"),
            line("revert", 2, "i2", "d2"),
            line("reapply", 3, "i3", "d3"),
        ]
        .concat();
        let n = parse_files(1, &[(1, text)]).unwrap();
        let chain = final_chain(&n);
        assert_eq!(chain[&3].id, "i3");
        assert!(sequence(&n).is_empty(), "{:?}", sequence(&n));
    }

    #[test]
    fn a_last_line_without_its_newline_is_dropped_as_torn() {
        let mut text = [line("genesis", 1, "i1", "d1"), line("apply", 2, "i2", "d2")].concat();
        text.pop();
        let n = parse_files(1, &[(1, text)]).unwrap();
        assert_eq!(n.lines.len(), 1);
        assert_eq!(n.torn, vec![(1, 2)]);
    }

    #[test]
    fn conservation_is_judged_on_every_line() {
        assert!(conservation(&node(1, "d3")).is_empty());
        let off = "{\"step\":\"apply\",\"h\":2,\"id\":\"a\",\"csd\":\"b\",\"chain\":\"c\",\
                   \"issued\":\"10\",\"burned\":\"1\",\"hosted\":\"8\"}\n";
        let n = parse_files(1, &[(1, off.to_owned())]).unwrap();
        let problems = conservation(&n);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("issued 10 minus burned 1"));
    }

    #[test]
    fn a_start_that_skips_a_height_or_opens_wrong_is_named() {
        let text = [line("apply", 5, "i5", "d5"), line("apply", 7, "i7", "d7")].concat();
        let n = parse_files(3, &[(2, text)]).unwrap();
        let problems = sequence(&n);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("opens with"));
        assert!(problems[1].contains("follows height 5"));
    }

    #[test]
    fn nodes_with_no_digest_line_are_reported() {
        assert_eq!(compare(&[]), vec!["no node wrote a digest line".to_owned()]);
        let empty = NodeDigests {
            node: 4,
            ..NodeDigests::default()
        };
        assert!(compare(&[empty]).len() == 1);
    }
}
