//! The name rules: syntax, the substring rule, the reserved names and the banned list.
//!
//! A name is 1 to 20 bytes, each a lowercase ASCII letter. A name offered to a registration is
//! then judged in this order, the first failure naming the refusal:
//!
//! 1. it holds neither `iceroot` nor `heartwood`, except in the genesis block
//!    (`name_forbidden_substring`);
//! 2. it is not exactly one of the reserved names (`name_reserved`);
//! 3. it holds no root of the banned list in force (`name_banned`).
//!
//! Whether a name is already held (`name_taken`) is a rule of the state, not of this module. The
//! reserved names and the banned list are versioned by the milestone key `names.listVersion`
//! ([`NameRules::for_version`]); the text of the lists is the specification's
//! (`docs/spec/banned-words-v1.txt`, read at build time), so there is one copy of it.
//!
//! Syntax is also checked while a body is read ([`check_syntax`]); the rules above are applied by
//! the operations that register a name, with the version in force at the block's height.

use thiserror::Error;

/// The longest name, in bytes.
pub const MAX_NAME_LEN: usize = 20;

/// The words no name outside the genesis block may contain.
const PROTECTED_WORDS: [&str; 2] = ["iceroot", "heartwood"];

/// The reserved names of list version 1: refused only when the whole name equals one.
const RESERVED_V1: [&str; 11] = [
    "admin",
    "support",
    "official",
    "team",
    "moderator",
    "security",
    "root",
    "validator",
    "system",
    "help",
    "staff",
];

/// The banned word roots of list version 1, one per line, `#` lines being comments.
const BANNED_V1: &str = include_str!("../../../../docs/spec/banned-words-v1.txt");

/// The list versions this release knows.
pub const LIST_VERSIONS: [u32; 1] = [1];

/// The rules of a list version could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RulesError {
    /// This release has no list of that version.
    #[error("list version {0} is not known")]
    UnknownVersion(u32),
    /// The shipped list of that version is not well formed.
    #[error("the list of version {0} is malformed")]
    MalformedList(u32),
}

/// A name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NameError {
    /// The name is not 1 to 20 lowercase ASCII letters.
    #[error("a name is 1 to 20 letters a to z")]
    BadName,
    /// The name holds `iceroot` or `heartwood` outside the genesis block.
    #[error("the name holds a protected word")]
    ForbiddenSubstring,
    /// The name is one of the reserved names.
    #[error("the name is reserved")]
    Reserved,
    /// The name holds a root of the banned list.
    #[error("the name holds a banned word")]
    Banned,
}

impl NameError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            NameError::BadName => "bad_name",
            NameError::ForbiddenSubstring => "name_forbidden_substring",
            NameError::Reserved => "name_reserved",
            NameError::Banned => "name_banned",
        }
    }
}

/// The text of `bytes` as a name, if it is one: 1 to 20 bytes, each `a` to `z`.
pub fn check_syntax(bytes: &[u8]) -> Result<&str, NameError> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN || !bytes.iter().all(u8::is_ascii_lowercase) {
        return Err(NameError::BadName);
    }
    std::str::from_utf8(bytes).map_err(|_| NameError::BadName)
}

/// The reserved names and the banned list of one list version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRules {
    version: u32,
    reserved: &'static [&'static str],
    banned: Vec<&'static str>,
}

impl NameRules {
    /// The rules of list version `version`. A version this release does not know is
    /// [`RulesError::UnknownVersion`]; a shipped list that is not ASCII with `\n` line ends, or
    /// that lacks the shape the specification asks for (see [`list_is_well_formed`]), is
    /// [`RulesError::MalformedList`], so a damaged list is never loaded as a rule that silently
    /// never matches. Building the rules parses the list, so a caller builds them once per
    /// milestone and not per transaction.
    pub fn for_version(version: u32) -> Result<NameRules, RulesError> {
        let (reserved, text): (&'static [&'static str], &'static str) = match version {
            1 => (&RESERVED_V1, banned_v1()),
            _ => return Err(RulesError::UnknownVersion(version)),
        };
        let plain = text
            .bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b));
        let banned = parse_list(text);
        if !plain || !list_is_well_formed(&banned) {
            return Err(RulesError::MalformedList(version));
        }
        Ok(NameRules {
            version,
            reserved,
            banned,
        })
    }

    /// The list version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The reserved names.
    pub fn reserved(&self) -> &[&'static str] {
        self.reserved
    }

    /// The banned word roots, in list order.
    pub fn banned(&self) -> &[&'static str] {
        &self.banned
    }
}

/// Whether a list has the shape `names.md` asks for: 50 to 150 roots, each 4 to 20 lowercase
/// letters, none repeated and none inside another (the shorter one already covers it).
pub fn list_is_well_formed(roots: &[&str]) -> bool {
    (50..=150).contains(&roots.len())
        && roots.iter().all(|root| {
            (4..=20).contains(&root.len()) && root.bytes().all(|b| b.is_ascii_lowercase())
        })
        && roots.iter().enumerate().all(|(i, a)| {
            roots
                .iter()
                .enumerate()
                .all(|(j, b)| i == j || (a != b && !b.contains(a)))
        })
}

/// The shipped text of list version 1 (or, with the `list-override` test seam, the text a test
/// put in its place on this thread).
fn banned_v1() -> &'static str {
    #[cfg(feature = "list-override")]
    if let Some(text) = OVERRIDE.with(std::cell::Cell::get) {
        return text;
    }
    BANNED_V1
}

#[cfg(feature = "list-override")]
thread_local! {
    static OVERRIDE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Test seam (`list-override`): read `text` as the list of version 1 on the calling thread, as a
/// build whose list file was changed (by a checkout that rewrote its line ends, say) would hold it.
/// Other threads keep the shipped list. A release build has no such function.
#[cfg(feature = "list-override")]
pub fn damage_list_for_tests(text: &'static str) {
    OVERRIDE.with(|cell| cell.set(Some(text)));
}

/// The roots of a list text: one per line, without blank lines and `#` comments.
fn parse_list(text: &'static str) -> Vec<&'static str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Judge a name offered to a registration: its syntax, then the substring rule (lifted when
/// `in_genesis`), the reserved names and the banned list of `rules`.
pub fn check_name(name: &str, rules: &NameRules, in_genesis: bool) -> Result<(), NameError> {
    check_syntax(name.as_bytes())?;
    if !in_genesis && PROTECTED_WORDS.iter().any(|word| name.contains(word)) {
        return Err(NameError::ForbiddenSubstring);
    }
    if rules.reserved.contains(&name) {
        return Err(NameError::Reserved);
    }
    if rules.banned.iter().any(|root| name.contains(root)) {
        return Err(NameError::Banned);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> NameRules {
        NameRules::for_version(1).expect("version 1 exists")
    }

    #[test]
    fn the_list_of_version_one_has_the_shape_the_specification_asks_for() {
        let rules = rules();
        let banned = rules.banned();
        assert!((50..=150).contains(&banned.len()), "{} roots", banned.len());
        for root in banned {
            assert!((4..=20).contains(&root.len()), "{root}");
            assert!(root.bytes().all(|b| b.is_ascii_lowercase()), "{root}");
        }
        for (i, a) in banned.iter().enumerate() {
            for (j, b) in banned.iter().enumerate() {
                assert!(i == j || !b.contains(a), "{b} holds {a}");
            }
        }
        assert_eq!(rules.reserved().len(), 11);
        assert_eq!(rules.version(), 1);
        assert_eq!(
            NameRules::for_version(0),
            Err(RulesError::UnknownVersion(0))
        );
        assert_eq!(
            NameRules::for_version(2),
            Err(RulesError::UnknownVersion(2))
        );
        // The list of versions and the versions that load are the same set.
        let newest = LIST_VERSIONS.iter().max().copied().unwrap_or(0);
        for version in LIST_VERSIONS {
            assert_eq!(
                NameRules::for_version(version).map(|rules| rules.version()),
                Ok(version)
            );
        }
        assert_eq!(
            NameRules::for_version(newest + 1),
            Err(RulesError::UnknownVersion(newest + 1))
        );
    }

    #[test]
    fn the_shape_check_refuses_a_list_that_would_silently_never_match() {
        let roots = rules().banned().to_vec();
        assert!(list_is_well_formed(&roots));
        assert!(!list_is_well_formed(&roots[..49]));
        let mut upper = roots.clone();
        upper[0] = "Anilingus";
        assert!(!list_is_well_formed(&upper));
        let mut short = roots.clone();
        short[0] = "abc";
        assert!(!list_is_well_formed(&short));
        let mut repeated = roots.clone();
        repeated[1] = repeated[0];
        assert!(!list_is_well_formed(&repeated));
        let mut inside = roots.clone();
        inside[1] = "xxanilingusxx";
        assert!(!list_is_well_formed(&inside));
        assert!(!list_is_well_formed(&[]));
    }

    #[test]
    fn the_reserved_names_are_the_table_of_the_specification() {
        // names.md section 3: the backticked cells of the table rows.
        let text = include_str!("../../../../docs/spec/names.md");
        let section = text
            .split("## 3. Reserved names")
            .nth(1)
            .and_then(|rest| rest.split("\n## 4.").next())
            .expect("section 3");
        let mut listed: Vec<&str> = section
            .lines()
            .filter(|line| line.starts_with('|'))
            .flat_map(|line| line.split('`').skip(1).step_by(2))
            .collect();
        listed.sort_unstable();
        let mut coded = rules().reserved().to_vec();
        coded.sort_unstable();
        assert_eq!(listed, coded);
    }

    #[test]
    fn the_list_of_version_one_is_pinned() {
        // The text of the list is a consensus rule. Approving the list text (or any later change
        // before the network starts) changes this value; after the network starts a change is a
        // new version file and a new `names.listVersion`, never an edit of version 1.
        let digest = heartwood_primitives::hash::sha256(BANNED_V1.as_bytes());
        assert_eq!(
            heartwood_primitives::hex::encode(&digest),
            "6bf6ade38ac57349077b49669b89ee85cfb2f46be6e250cd32d1ae622993f014"
        );
    }

    #[test]
    fn syntax_is_one_to_twenty_lowercase_letters() {
        for good in ["a", "z", "alice", "abcdefghijklmnopqrst"] {
            assert_eq!(check_syntax(good.as_bytes()), Ok(good), "{good}");
        }
        for bad in [
            "",
            "abcdefghijklmnopqrstu",
            "Alice",
            "ALICE",
            "alice1",
            "1",
            "al-ice",
            "al ice",
            "al_ice",
            "é",
        ] {
            assert_eq!(
                check_syntax(bad.as_bytes()),
                Err(NameError::BadName),
                "{bad}"
            );
        }
        assert_eq!(check_syntax(b"abc\x00"), Err(NameError::BadName));
        assert_eq!(check_syntax(&[0x61, 0xc3, 0xa9]), Err(NameError::BadName));
    }

    #[test]
    fn the_examples_of_the_specification() {
        let rules = rules();
        let at_height = |name: &str| check_name(name, &rules, false);
        for (name, expected) in [
            ("alice", Ok(())),
            ("a", Ok(())),
            ("abcdefghijklmnopqrst", Ok(())),
            ("abcdefghijklmnopqrstu", Err(NameError::BadName)),
            ("", Err(NameError::BadName)),
            ("Alice", Err(NameError::BadName)),
            ("alice1", Err(NameError::BadName)),
            ("iceroot", Err(NameError::ForbiddenSubstring)),
            ("myheartwoodpool", Err(NameError::ForbiddenSubstring)),
            ("iceroo", Ok(())),
            ("admin", Err(NameError::Reserved)),
            ("administrator", Ok(())),
            ("rootbeer", Ok(())),
            ("validatoraa", Ok(())),
            ("xscammerx", Err(NameError::Banned)),
        ] {
            assert_eq!(at_height(name), expected, "{name}");
        }
    }

    #[test]
    fn every_reserved_name_is_refused_whole_and_not_as_a_part() {
        let rules = rules();
        for name in rules.reserved() {
            assert_eq!(
                check_name(name, &rules, false),
                Err(NameError::Reserved),
                "{name}"
            );
            assert_eq!(
                check_name(name, &rules, true),
                Err(NameError::Reserved),
                "{name}"
            );
            let longer = format!("{name}x");
            assert_eq!(check_name(&longer, &rules, false), Ok(()), "{longer}");
        }
    }

    #[test]
    fn a_banned_root_is_refused_at_the_start_the_end_and_the_middle() {
        let rules = rules();
        for root in rules.banned() {
            for name in [
                format!("x{root}"),
                format!("{root}x"),
                format!("x{root}y"),
                root.to_string(),
            ] {
                if name.len() > MAX_NAME_LEN {
                    continue;
                }
                assert_eq!(
                    check_name(&name, &rules, false),
                    Err(NameError::Banned),
                    "{name}"
                );
                assert_eq!(
                    check_name(&name, &rules, true),
                    Err(NameError::Banned),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn the_genesis_block_lifts_only_the_substring_rule() {
        let rules = rules();
        assert_eq!(check_name("iceroot", &rules, true), Ok(()));
        assert_eq!(check_name("myheartwoodpool", &rules, true), Ok(()));
        assert_eq!(
            check_name("iceroot", &rules, false),
            Err(NameError::ForbiddenSubstring)
        );
        // The syntax still applies, and so do the reserved names and the banned list.
        assert_eq!(
            check_name("iceroot1", &rules, true),
            Err(NameError::BadName)
        );
        assert_eq!(
            check_name("icerootscammer", &rules, true),
            Err(NameError::Banned)
        );
    }

    #[test]
    fn the_substring_rule_comes_before_the_banned_list() {
        let rules = rules();
        assert_eq!(
            check_name("icerootscammer", &rules, false),
            Err(NameError::ForbiddenSubstring)
        );
    }

    #[test]
    fn codes_are_stable() {
        assert_eq!(NameError::BadName.code(), "bad_name");
        assert_eq!(
            NameError::ForbiddenSubstring.code(),
            "name_forbidden_substring"
        );
        assert_eq!(NameError::Reserved.code(), "name_reserved");
        assert_eq!(NameError::Banned.code(), "name_banned");
    }
}
