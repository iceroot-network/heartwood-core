//! Configuration and key files: the node's loaders, the log level, the run directory, the key file,
//! the configuration directory and stray key files. The loader gate lives here: no node loader runs
//! while others can write the configuration directory.

use std::path::PathBuf;

use heartwood_kernel::log::Level;

use crate::doctor::registry::CheckInput;
use crate::doctor::report::{Advice, Basis, Fact, Finding, Status, Untrusted, UntrustedSource};
use crate::doctor::report::{Status::Fail, Status::Pass, Status::Warn, keys};
use crate::doctor::seams::{FileFacts, FileKind, Meta, Subject, subject_of};
use crate::doctor::view::{NodeDir, NodeFile, Reason, Source, Unknown};
use crate::seams::Role;

/// A finding whose facts are its advice's values.
fn found(
    input: &CheckInput<'_>,
    subject: Subject,
    (status, basis): (Status, Basis),
    key: &'static str,
    values: Vec<(&'static str, Fact)>,
) -> Finding {
    let mut finding = Finding::new(input.id(), subject, status, basis, Advice::key(key));
    finding.advice.values.clone_from(&values);
    finding.facts = values;
    finding
}

/// A file's path and permission mode, as facts.
fn path_mode(path: PathBuf, mode: u32) -> Vec<(&'static str, Fact)> {
    vec![("path", Fact::Path(path)), ("mode", Fact::Mode(mode))]
}

/// One finding for each role the check is about: `skipped` when the role is not on this host.
pub(super) fn per_role(
    input: &CheckInput<'_>,
    judge: impl Fn(Role, Subject) -> Finding,
) -> Vec<Finding> {
    let presence = input.view.roles_present();
    let explicit = input.options.roles == crate::doctor::RoleSelection::Indexer;
    let about = |role: &Role| {
        let subject = subject_of(*role);
        input.entry.subjects.contains(&subject)
            && input.options.roles.wants(subject)
            && (*role != Role::Indexer || explicit || presence.is_ok_and(|p| p.indexer))
    };
    let one = |role: Role| match presence {
        _ if explicit && role == Role::Indexer => judge(role, subject_of(role)),
        Err(unknown) => Finding::unknown(input.id(), subject_of(role), &unknown),
        Ok(present) if !present.has(role) => {
            Finding::skipped(input.id(), subject_of(role), keys::SKIPPED_ABSENT)
        }
        Ok(_) => judge(role, subject_of(role)),
    };
    crate::doctor::view::RolePresence::ROLES
        .into_iter()
        .filter(about)
        .map(one)
        .collect()
}

/// The metadata that counts: a link's target's, when it has one.
fn meta(facts: &FileFacts) -> Meta {
    facts.target.unwrap_or(facts.own)
}

/// Whether a group or other write bit lets users other than its own replace what a directory holds
/// (a parent with the sticky bit keeps others from renaming or removing what is not theirs).
fn write_bits(facts: &FileFacts, parent: bool) -> bool {
    let mode = meta(facts).mode;
    mode & 0o022 != 0 && !(parent && mode & 0o1000 != 0)
}

/// Whether a directory is of an owner that is neither the doctor's user `uid` nor root: an owner can
/// always rename and remove the entries of its directory, whatever the mode. Never when the user is
/// not known (`/proc` unreadable), where the write bits alone decide.
fn other_owner(facts: &FileFacts, uid: Option<u32>) -> bool {
    let owner = meta(facts).uid;
    uid.is_some_and(|uid| owner != uid && owner != 0)
}

/// Whether users other than `uid`'s own can replace what a directory holds.
fn replaceable(facts: &FileFacts, parent: bool, uid: Option<u32>) -> bool {
    write_bits(facts, parent) || other_owner(facts, uid)
}

/// The path of `file` in the scope, for a finding about a file that is not there.
fn path(input: &CheckInput<'_>, file: NodeFile) -> (&'static str, Fact) {
    let path = file.path(input.view.scope()).unwrap_or_default();
    ("path", Fact::Path(path))
}

/// `config.load`.
pub fn load(input: &CheckInput<'_>) -> Vec<Finding> {
    per_role(input, |of, subject| {
        let view = input.view;
        let loaded = match subject {
            Subject::Indexer => view.indexer_config().map(<[String]>::to_vec),
            Subject::Relay => view.relay_config().map(|f| f.warnings.clone()),
            _ => view.forger_config().map(|f| f.warnings.clone()),
        };
        let role = ("role", Fact::Word(subject.name()));
        let config = |status| (status, Basis::Config);
        match loaded {
            Err(unknown) if unknown.reason == Reason::LoaderRefused => {
                let Some(file) = view.refused_file(of) else {
                    return found(input, subject, config(Fail), "refused", vec![role]);
                };
                let values = vec![role, ("path", Fact::Path(file))];
                found(input, subject, config(Fail), "refused-file", values)
            }
            Err(unknown) => Finding::unknown(input.id(), subject, &unknown),
            Ok(warnings) if warnings.is_empty() => {
                found(input, subject, config(Pass), "loads", vec![role])
            }
            Ok(warnings) => {
                let count = (
                    "count",
                    Fact::Int(warnings.len().try_into().unwrap_or(i64::MAX)),
                );
                let mut finding =
                    found(input, subject, config(Warn), "warnings", vec![role, count]);
                let (source, at_ms) = (UntrustedSource::ConfigWarning, None);
                let text = |text| Untrusted {
                    source,
                    at_ms,
                    text,
                };
                finding.untrusted = warnings.into_iter().map(text).collect();
                finding
            }
        }
    })
}

/// `config.log-level`.
pub fn log_level(input: &CheckInput<'_>) -> Vec<Finding> {
    per_role(input, |role, subject| {
        let level = match role == Role::Relay {
            true => input.view.relay_config().map(|facts| facts.file_log_level),
            false => input.view.forger_config().map(|facts| facts.file_log_level),
        };
        let level = match level {
            Err(unknown) => return Finding::unknown(input.id(), subject, &unknown),
            Ok(level) => level,
        };
        let (status, key) = match level >= Level::Info {
            true => (Pass, "detailed"),
            false => (Warn, "too-high"),
        };
        let values = vec![
            ("role", Fact::Word(role.name())),
            ("level", Fact::Word(level.name())),
        ];
        found(input, subject, (status, Basis::Config), key, values)
    })
}

/// `config.run-dir`.
pub fn run_dir(input: &CheckInput<'_>) -> Vec<Finding> {
    let finding =
        |status, key, values| found(input, Subject::Host, (status, Basis::System), key, values);
    vec![match input.view.file(NodeFile::RunDir) {
        Err(unknown) => Finding::unknown(input.id(), Subject::Host, &unknown),
        Ok(None) => finding(Pass, "absent", vec![path(input, NodeFile::RunDir)]),
        Ok(Some(facts)) => {
            let meta = meta(&facts);
            let values = path_mode(facts.path, meta.mode);
            match input.view.own_uid() {
                Ok(uid) if uid != meta.uid => finding(Fail, "other-user", values),
                _ if meta.mode & 0o077 != 0 => finding(Warn, "open", values),
                _ => finding(Pass, "private", values),
            }
        }
    }]
}

/// Why the node refuses a sealed key file or `node-key.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusedKey {
    /// A permission lets group or others read or write the file.
    Open,
    /// The file belongs to a different user than the node.
    OtherUser,
    /// The path is not a regular file (including a symbolic link).
    NotFile,
}

/// Whether the node refuses a key file with these facts. When the doctor's uid is unavailable,
/// ownership is not judged; the permission and file-kind checks still apply.
fn refused_key(facts: &FileFacts, uid: Option<u32>) -> Option<RefusedKey> {
    if facts.own.kind != FileKind::File {
        Some(RefusedKey::NotFile)
    } else if facts.own.mode & 0o077 != 0 {
        Some(RefusedKey::Open)
    } else if uid.is_some_and(|uid| facts.own.uid != uid) {
        Some(RefusedKey::OtherUser)
    } else {
        None
    }
}

/// `keys.file` about `<config>/node-key.json`, which a relay and an indexer do not start without.
fn node_key(input: &CheckInput<'_>, subject: Subject) -> Finding {
    let finding = |status, key, values| found(input, subject, (status, Basis::System), key, values);
    match input.view.file(NodeFile::NodeKey) {
        Err(unknown) => Finding::unknown(input.id(), subject, &unknown),
        Ok(None) => finding(Fail, "node-missing", vec![path(input, NodeFile::NodeKey)]),
        Ok(Some(facts)) => {
            let (status, key) = match refused_key(&facts, input.view.own_uid().ok()) {
                Some(RefusedKey::Open) => (Fail, "node-open"),
                Some(RefusedKey::OtherUser) => (Fail, "node-other-user"),
                Some(RefusedKey::NotFile) => (Fail, "node-not-file"),
                None => (Pass, "private"),
            };
            finding(status, key, path_mode(facts.path, facts.own.mode))
        }
    }
}

/// `keys.file` about the sealed key files beside them: a finding for those that others can reach
/// and one for those that are no regular file, each naming the first. Which role names a file
/// stands in files that the doctor does not open, so these are about the host.
fn sealed_keys(input: &CheckInput<'_>) -> Vec<Finding> {
    let keys = match input.view.sealed_keys() {
        Err(unknown) => return vec![Finding::unknown(input.id(), Subject::Host, &unknown)],
        Ok(keys) => keys,
    };
    let uid = input.view.own_uid().ok();
    let about = |(reason, key)| {
        let mut bad = keys.iter().filter(|file| refused_key(file, uid) == Some(reason));
        let first = bad.next()?;
        let mut values = path_mode(first.path.clone(), first.own.mode);
        let more = bad.count().try_into().unwrap_or(i64::MAX);
        values.push(("more", Fact::Int(more)));
        let row = (Fail, Basis::System);
        Some(found(input, Subject::Host, row, key, values))
    };
    let kinds = [
        (RefusedKey::Open, "sealed-open"),
        (RefusedKey::OtherUser, "sealed-other-user"),
        (RefusedKey::NotFile, "sealed-not-file"),
    ];
    kinds.into_iter().filter_map(about).collect()
}

/// `keys.file`: the key files' metadata, never their contents.
pub fn keys_file(input: &CheckInput<'_>) -> Vec<Finding> {
    let mut all = per_role(input, |role, subject| {
        if role != Role::Forger {
            return node_key(input, subject);
        }
        let finding =
            |status, key, values| found(input, subject, (status, Basis::System), key, values);
        let facts = match input.view.file(NodeFile::KeyFile) {
            Err(unknown) => return Finding::unknown(input.id(), subject, &unknown),
            Ok(None) => return finding(Fail, "missing", vec![path(input, NodeFile::KeyFile)]),
            Ok(Some(facts)) => facts,
        };
        let meta = meta(&facts);
        let other_user = input.view.own_uid().is_ok_and(|uid| uid != meta.uid);
        let values = path_mode(facts.path, meta.mode);
        match meta.kind {
            FileKind::File if facts.own.kind == FileKind::Symlink => finding(Fail, "link", values),
            FileKind::File if meta.mode & 0o077 != 0 => finding(Fail, "open", values),
            FileKind::File if other_user => finding(Fail, "other-user", values),
            FileKind::File if meta.mode & 0o100 != 0 => finding(Warn, "exec", values),
            FileKind::File => finding(Pass, "private", values),
            _ => finding(Fail, "not-file", values),
        }
    });
    if all.iter().any(|finding| finding.status != Status::Skipped) {
        all.extend(sealed_keys(input));
    }
    all
}

/// `keys.dir`: the configuration directory and its parent, which the loader gate also reads.
pub fn keys_dir(input: &CheckInput<'_>) -> Vec<Finding> {
    let view = input.view;
    let finding =
        |status, key, values| found(input, Subject::Host, (status, Basis::System), key, values);
    let (dir, parent) = (NodeFile::Dir(NodeDir::Config), NodeFile::ConfigParent);
    let config = path(input, dir);
    let uid = view.own_uid().ok();
    vec![match (view.file(dir), view.file(parent)) {
        (Err(unknown), _) | (_, Err(unknown)) => {
            Finding::unknown(input.id(), Subject::Host, &unknown)
        }
        (Ok(dir), Ok(parent)) => {
            let mut dirs = [(dir, false), (parent, true)].into_iter();
            let open = dirs.find_map(|(f, is_parent)| {
                let open = f.filter(|f| replaceable(f, is_parent, uid));
                open.map(|f| (f, is_parent))
            });
            match open {
                Some((open, is_parent)) => {
                    let key = if write_bits(&open, is_parent) {
                        "open"
                    } else {
                        "other-user"
                    };
                    finding(Fail, key, path_mode(open.path.clone(), meta(&open).mode))
                }
                None => finding(Pass, "private", vec![config]),
            }
        }
    }]
}

/// `keys.stray`: a key file on a host where no forger of the instance runs or has run, by the
/// same presence the other checks read (its process and run files), so that it never names a key
/// file stray beside a forger the doctor asks to start.
pub fn keys_stray(input: &CheckInput<'_>) -> Vec<Finding> {
    per_role(input, |_, subject| {
        let finding =
            |status, key, values| found(input, subject, (status, Basis::System), key, values);
        let forger = input.view.roles_present().map(|p| p.has(Role::Forger));
        match (input.view.file(NodeFile::KeyFile), forger) {
            (Ok(None), _) => finding(Pass, "none", Vec::new()),
            (Err(unknown), _) | (_, Err(unknown)) => {
                Finding::unknown(input.id(), subject, &unknown)
            }
            (Ok(Some(_)), Ok(true)) => finding(Pass, "forger", Vec::new()),
            (Ok(Some(facts)), Ok(false)) => {
                finding(Warn, "stray", vec![("path", Fact::Path(facts.path))])
            }
        }
    })
}

/// Whether the node's loaders may run, from the metadata of the configuration directory `dir`
/// and its parent and the doctor's user `uid`: not while a user other than the one running the node
/// can write or replace either (a directory of another owner counts), since such a user could have
/// planted a link to the key file there. The view calls it before every loader.
pub fn loader_gate(
    dir: Option<&FileFacts>,
    parent: Option<&FileFacts>,
    uid: Option<u32>,
) -> Result<(), Unknown> {
    let open = dir.is_some_and(|dir| replaceable(dir, false, uid))
        || parent.is_some_and(|parent| replaceable(parent, true, uid));
    match open {
        true => Err(Unknown::new(Source::Config, Reason::KeysDirUnsafe)),
        false => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(uid: u32, mode: u32) -> FileFacts {
        let own = Meta {
            kind: FileKind::Dir,
            mode,
            uid,
            gid: uid,
            size: 64,
            dev: 1,
            ino: 7,
            nlink: 1,
            modified_ms: 0,
        };
        FileFacts {
            path: PathBuf::from("/nodes/node1/config"),
            own,
            target: None,
            link_target: None,
        }
    }

    #[test]
    fn sealed_key_refusal_checks_kind_permissions_and_owner() {
        let (me, other) = (1000, 2000);
        let mut facts = FileFacts {
            path: PathBuf::from("/nodes/node1/config/node.key"),
            own: Meta {
                kind: FileKind::File,
                mode: 0o600,
                uid: me,
                gid: me,
                size: 64,
                dev: 1,
                ino: 8,
                nlink: 1,
                modified_ms: 0,
            },
            target: None,
            link_target: None,
        };
        assert_eq!(refused_key(&facts, Some(me)), None);
        assert_eq!(refused_key(&facts, Some(other)), Some(RefusedKey::OtherUser));
        assert_eq!(refused_key(&facts, None), None);

        facts.own.mode = 0o640;
        assert_eq!(refused_key(&facts, Some(me)), Some(RefusedKey::Open));
        facts.own.mode = 0o600;
        facts.own.kind = FileKind::Symlink;
        assert_eq!(refused_key(&facts, Some(me)), Some(RefusedKey::NotFile));
    }

    #[test]
    fn the_loader_gate_closes_for_a_directory_of_another_user_whatever_its_mode() {
        let (me, other) = (1000, 2000);
        assert!(loader_gate(Some(&dir(me, 0o700)), Some(&dir(me, 0o755)), Some(me)).is_ok());
        assert!(loader_gate(Some(&dir(me, 0o700)), Some(&dir(0, 0o755)), Some(me)).is_ok());
        for (config, parent) in [
            (dir(other, 0o755), dir(me, 0o700)),
            (dir(me, 0o700), dir(other, 0o700)),
        ] {
            let gate = loader_gate(Some(&config), Some(&parent), Some(me));
            assert_eq!(
                gate,
                Err(Unknown::new(Source::Config, Reason::KeysDirUnsafe))
            );
        }
    }
}
