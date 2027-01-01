//! A stopped pair. An interrupted primary commit is recoverable, the opposite order is refused.
//! The caller holds all process locks from inspection through binary replacement.
use super::{INDEX_SCHEMA_STEP, rows::bad, schema};
use super::{INDEX_VERSION as PLAIN, SEALED_INDEX_VERSION as SEALED};
use crate::{ChainRead, DatabaseError, Reader, Settings, connection, read};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    fs,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, DatabaseError>;

fn io(e: std::io::Error) -> DatabaseError {
    bad(e.to_string())
}

fn inspect(path: &Path) -> Result<Option<Connection>> {
    if !path.try_exists().map_err(io)? {
        return Ok(None);
    }
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    c.pragma_update(None, "trusted_schema", false)?;
    Ok(Some(c))
}

fn version(c: &Connection) -> Result<u32> {
    Ok(c.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

fn index(data: &Path) -> PathBuf {
    data.join("indexer/index.sqlite")
}

fn versions(data: &Path, activation: u32) -> Result<(u32, u32)> {
    let primary = inspect(&Settings::in_data_dir(data).path)?;
    let derived = inspect(&index(data))?;
    let p = primary.as_ref().map(version).transpose()?.unwrap_or(0);
    let i = derived.as_ref().map(version).transpose()?.unwrap_or(0);
    if p == 4 && i == SEALED {
        return Err(bad("reversed upgrade: primary must precede index"));
    }
    // An index of an earlier version (6, or 7 for one with sealed history) is not converted.
    if (1..PLAIN).contains(&i) {
        let shown = index(data).display().to_string();
        return Err(bad(format!(
            "the index {shown} has version {i}: it is not converted; clear it and let the indexer build it again (operating.md section 12)"
        )));
    }
    if activation == 0
        || (primary.is_some() && p == 0)
        || (derived.is_some() && i == 0)
        || !matches!((p, i), (0, 0) | (4, 0 | PLAIN) | (5, 0 | PLAIN | SEALED))
    {
        return Err(bad("unsupported store pair"));
    }
    if let Some(ref c) = primary
        && p == 5
    {
        schema::check_schema(c, activation)?;
        if i == PLAIN && schema::cursor(c)? != 0 {
            return Err(bad("sealed primary with legacy index"));
        }
    }
    if let Some(c) = derived
        && i == SEALED
    {
        let h: u32 = c.query_row(
            "SELECT activation FROM seal_line WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let primary = primary.as_ref().ok_or_else(|| bad("missing primary"))?;
        let line:u32=c.query_row("SELECT through FROM seal_line WHERE singleton=1 AND ((through=0 AND last_id=coalesce((SELECT value FROM meta WHERE key='ceremony_id'),zeroblob(32))) OR
            (through>0 AND EXISTS(SELECT 1 FROM blocks WHERE height=through AND id=last_id)))",[],|r|r.get(0))?;
        if line > schema::cursor(primary)? {
            return Err(bad("index cursor ahead of primary"));
        }
        if h != activation {
            return Err(bad("index activation mismatch"));
        }
    }
    Ok((p, i))
}

/// Reject partial conversions before startup can consume state-clear markers.
pub fn require_ready(data: &Path, activation: u32) -> Result<()> {
    match versions(data, activation)? {
        (0, 0) | (5, 0 | SEALED) => Ok(()),
        _ => Err(bad(
            "finish the stopped primary-first upgrade before starting",
        )),
    }
}

fn integrity(c: &Connection) -> Result<()> {
    if c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? != "ok"
        || c.prepare("PRAGMA foreign_key_check")?.exists([])?
    {
        return Err(bad("store integrity check failed"));
    }
    Ok(())
}

fn writer(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    if connection::configure(&c)? != "wal" {
        return Err(bad("WAL required for upgrade"));
    }
    Ok(c)
}

fn step(path: &Path, from: u32, activation: u32) -> Result<()> {
    let mut c = writer(path)?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if version(&tx)? != from {
        return Err(bad("store changed during upgrade"));
    }
    match from {
        4 => {
            schema::install(&tx, activation)?;
            schema::check_schema(&tx, activation)?;
        }
        PLAIN => {
            tx.execute_batch(INDEX_SCHEMA_STEP)?;
            tx.execute(
                "INSERT INTO seal_line VALUES(1,?1,0,coalesce((SELECT value FROM meta WHERE key='ceremony_id'),zeroblob(32)))",
                [activation],
            )?;
            tx.pragma_update(None, "user_version", SEALED)?;
        }
        _ => return Err(bad("unexpected upgrade step")),
    }
    tx.commit()?;
    Ok(())
}

fn tip(c: &Connection) -> Result<Option<(u32, Vec<u8>)>> {
    Ok(c.query_row(
        "SELECT height,id FROM blocks ORDER BY height DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

fn match_pair(primary: &Connection, derived: &Connection, ceremony: &[u8; 32]) -> Result<()> {
    derived.prepare("SELECT b.id,b.previous,b.transactions,b.payload_length,b.payload_root,b.witness_root,t.position,t.bytes,t.size,f.finalized,e.id
        FROM blocks b,transactions t,finality_heights f,stream_events e LIMIT 0")?;
    if let Some(meta) = read::meta(primary)?
        && !derived
            .prepare("SELECT 1 FROM blocks WHERE height=1 AND id=?1 AND previous=?2")?
            .exists(rusqlite::params![meta.genesis_id, ceremony])?
    {
        return Err(bad("wrong index genesis"));
    }
    if tip(primary)? != tip(derived)? {
        return Err(bad("index tip differs from primary"));
    }
    let value = |key: &str| {
        derived
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()
    };
    if value("stream_epoch")?.is_none_or(|e| e.len() != 8)
        || value("halt_code")?.is_some()
        || value("mismatch")?.is_some()
    {
        return Err(bad("invalid or halted index"));
    }
    let chain = value("chain_id")?;
    let genesis = value("genesis_hash")?;
    let id = value("ceremony_id")?;
    match read::meta(primary)? {
        Some(m)
            if chain.as_deref() == Some(&m.chain_id.to_be_bytes()[..])
                && genesis.as_deref() == Some(&m.genesis_id[..])
                && id.as_deref() == Some(&ceremony[..]) =>
        {
            Ok(())
        }
        None if tip(primary)?.is_none() && chain.is_none() && genesis.is_none() && id.is_none() => {
            Ok(())
        }
        _ => Err(bad("index identity differs from primary")),
    }
}

// A closed, durable image, independent of the WAL. No VACUUM or rowid references.
fn backup(src: &Path, dst: &Path) -> Result<()> {
    let c = writer(src)?;
    let blocked: i64 = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    if blocked != 0 {
        return Err(DatabaseError::Busy);
    }
    let mut file = fs::File::create_new(dst).map_err(io)?;
    std::io::copy(&mut fs::File::open(src).map_err(io)?, &mut file).map_err(io)?;
    file.sync_all().map_err(io)?;
    let copy = inspect(dst)?.ok_or_else(|| bad("missing backup"))?;
    integrity(&copy)?;
    if version(&c)? != version(&copy)? || tip(&c)? != tip(&copy)? {
        return Err(bad("stale backup"));
    }
    Ok(())
}

/// Verified work for a single profile. Build all plans before changing any store.
pub struct Upgrade {
    data: PathBuf,
    activation: u32,
    prior: (u32, u32),
    primary: Connection,
    derived: Option<Connection>,
    revisions: (Revision, Option<Revision>),
}

type Revision = (i64, u64, u64);

fn revision(c: &Connection, path: &Path) -> Result<Revision> {
    use std::os::unix::fs::MetadataExt;
    let meta = path.symlink_metadata().map_err(io)?;
    Ok((
        c.pragma_query_value(None, "data_version", |r| r.get(0))?,
        meta.dev(),
        meta.ino(),
    ))
}

fn revisions(
    data: &Path,
    p: &Connection,
    i: Option<&Connection>,
) -> Result<(Revision, Option<Revision>)> {
    Ok((
        revision(p, &Settings::in_data_dir(data).path)?,
        i.map(|c| revision(c, &index(data))).transpose()?,
    ))
}

fn checked_pair(
    data: &Path,
    ceremony: &[u8; 32],
    selected: bool,
) -> Result<(Connection, Option<Connection>)> {
    let primary =
        inspect(&Settings::in_data_dir(data).path)?.ok_or_else(|| bad("missing primary"))?;
    if selected && index(data).is_symlink() {
        return Err(bad("index path is a symbolic link"));
    }
    let derived = inspect(&index(data))?;
    integrity(&primary)?;
    if let Some(c) = &derived {
        integrity(c)?;
        match_pair(&primary, c, ceremony)?;
        if selected
            && c.prepare("SELECT 1 FROM meta WHERE key='history_rebuild'")?
                .exists([])?
        {
            return Err(bad("pending index rebuild"));
        }
    }
    Ok((primary, derived))
}

impl Upgrade {
    /// Inspect one stopped profile before checkpointing any selected store. Keep
    /// the role locks held while checking the returned reader against local trust.
    pub fn inspect_selected(data: &Path, activation: u32, ceremony: &[u8; 32]) -> Result<Reader> {
        let (p, _) = versions(data, activation)?;
        let (primary, _derived) = checked_pair(data, ceremony, true)?;
        let configured = (p == super::PRIMARY_VERSION).then_some(activation);
        let reader = Reader::inspected(primary, configured)?;
        if !reader.integrity()?.is_ok() {
            return Err(bad("primary integrity check failed"));
        }
        Ok(reader)
    }

    /// Preflight both files, back up together and rehearse the actual migration and
    /// start on disposable images. The supplied callback verifies the local network,
    /// recovery records, applied fingerprints and external anchor on that restored copy.
    pub fn prepare(
        data: &Path,
        activation: u32,
        ceremony: &[u8; 32],
        verify: impl FnOnce(&Settings) -> std::result::Result<(), String>,
    ) -> Result<Option<Self>> {
        Self::prepare_pair(data, activation, ceremony, false, |s, _| verify(s))
    }

    /// Rehearse even an already upgraded profile on a disposable copy. A retry
    /// must recheck current trust and keep the ready pair in the revision checks
    /// until selection. No schema step runs twice.
    pub fn prepare_selected(
        data: &Path,
        activation: u32,
        ceremony: &[u8; 32],
        verify: impl FnOnce(&Settings, Option<&Path>) -> std::result::Result<(), String>,
    ) -> Result<Option<Self>> {
        Self::prepare_pair(data, activation, ceremony, true, verify)
    }

    fn prepare_pair(
        data: &Path,
        activation: u32,
        ceremony: &[u8; 32],
        selected: bool,
        verify: impl FnOnce(&Settings, Option<&Path>) -> std::result::Result<(), String>,
    ) -> Result<Option<Self>> {
        let prior = versions(data, activation)?;
        if !selected && matches!(prior, (0, 0) | (5, 0 | SEALED)) {
            return Ok(None);
        }
        let path = Settings::in_data_dir(data).path;
        let (primary, derived) = checked_pair(data, ceremony, selected)?;
        let dir = (0..1000)
            .map(|n| data.join(format!("before-history-{n}")))
            .find(|p| !p.exists())
            .ok_or_else(|| bad("no backup slot"))?;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).map_err(io)?;
        let saved = dir.join("blockchain.db");
        backup(&path, &saved)?;
        if derived.is_some() {
            backup(&index(data), &dir.join("index.sqlite"))?;
        }
        for d in [&dir, data] {
            fs::File::open(d).and_then(|f| f.sync_all()).map_err(io)?;
        }
        // A WAL reset can itself change data_version. Observe the closed backup point.
        let revisions = revisions(data, &primary, derived.as_ref())?;
        // A selected index opens its sibling primary on start. Exercise that
        // exact layout, leaving both checkpointed images outside the trial.
        let scratch = dir.join("restore");
        let trial = if selected {
            fs::create_dir_all(scratch.join("database")).map_err(io)?;
            Settings::in_data_dir(&scratch)
        } else {
            Settings {
                path: dir.join("restore.db"),
            }
        };
        fs::copy(&saved, &trial.path).map_err(io)?;
        if prior.0 == 4 {
            step(&trial.path, 4, activation)?;
        }
        let rehearse_index = |test: &Path| -> Result<()> {
            fs::copy(dir.join("index.sqlite"), test).map_err(io)?;
            if prior.1 == PLAIN {
                step(test, PLAIN, activation)?;
            }
            let c = writer(test)?;
            integrity(&c)?;
            match_pair(&writer(&trial.path)?, &c, ceremony)
        };
        if selected {
            let paired = derived.as_ref().map(|_| index(&scratch));
            if let Some(test) = &paired {
                fs::create_dir(scratch.join("indexer")).map_err(io)?;
                rehearse_index(test)?;
            }
            verify(&trial, paired.as_deref()).map_err(bad)?;
            fs::remove_dir_all(scratch).map_err(io)?;
        } else {
            verify(&trial, None).map_err(bad)?;
            if derived.is_some() {
                let test = dir.join("restore.sqlite");
                rehearse_index(&test)?;
                fs::remove_file(test).map_err(io)?;
            }
            fs::remove_file(trial.path).map_err(io)?;
        }
        Ok(Some(Self {
            data: data.to_owned(),
            activation,
            prior,
            primary,
            derived,
            revisions,
        }))
    }

    /// Each primary commit precedes any index commit. Old files are never selected
    /// from backups during retry, including after an interrupted primary commit.
    pub fn apply(plans: &[Self]) -> Result<()> {
        for p in plans {
            if versions(&p.data, p.activation)? != p.prior
                || revisions(&p.data, &p.primary, p.derived.as_ref())? != p.revisions
            {
                return Err(bad("stale upgrade plan"));
            }
        }
        for p in plans {
            if p.prior.0 == 4 {
                step(&Settings::in_data_dir(&p.data).path, 4, p.activation)?;
            }
        }
        for p in plans {
            if p.prior.1 == PLAIN {
                if versions(&p.data, p.activation)? != (5, PLAIN) {
                    return Err(bad("primary must precede index"));
                }
                step(&index(&p.data), PLAIN, p.activation)?;
            }
            require_ready(&p.data, p.activation)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("history-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let settings = Settings::in_data_dir(&dir);
        drop(Database::open(&settings).unwrap());
        fs::create_dir(dir.join("indexer")).unwrap();
        let c = Connection::open(index(&dir)).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL;
          CREATE TABLE meta(key TEXT PRIMARY KEY,value BLOB);
          INSERT INTO meta VALUES('stream_epoch',randomblob(8));
          CREATE TABLE blocks(height INTEGER PRIMARY KEY,id BLOB,previous BLOB,transactions INTEGER,payload_length INTEGER,payload_root BLOB,witness_root BLOB);
          CREATE TABLE transactions(id BLOB,position INTEGER,bytes BLOB,size INTEGER);
          CREATE TABLE finality_heights(finalized INTEGER);
          CREATE TABLE stream_events(id INTEGER);",
        )
        .unwrap();
        c.pragma_update(None, "user_version", PLAIN).unwrap();
        dir
    }

    fn plan(dir: &Path) -> Result<Option<Upgrade>> {
        Upgrade::prepare(dir, 23, &[0; 32], |s| {
            Database::open_sealing(s, 23)
                .map(drop)
                .map_err(|e| e.to_string())
        })
    }

    #[test]
    fn reversed_refused_before_backup_or_pending_clear() {
        let dir = fixture("reversed");
        let pending = dir.join("clear-saved-states.lock");
        fs::write(&pending, b"pending").unwrap();
        step(&index(&dir), PLAIN, 23).unwrap();
        assert!(
            require_ready(&dir, 23)
                .unwrap_err()
                .to_string()
                .contains("reversed")
        );
        assert!(plan(&dir).is_err());
        assert_eq!(fs::read(pending).unwrap(), b"pending");
        assert!(!dir.join("before-history-0").exists());
        assert_eq!(
            version(&writer(&Settings::in_data_dir(&dir).path).unwrap()).unwrap(),
            4
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn primary_first_and_resume_check_both_versions() {
        for resume in [false, true] {
            let dir = fixture(if resume { "resume" } else { "first" });
            if resume {
                step(&Settings::in_data_dir(&dir).path, 4, 23).unwrap();
            }
            assert!(require_ready(&dir, 23).is_err());
            let p = plan(&dir).unwrap().unwrap();
            let before = if resume { 5 } else { 4 };
            assert_eq!(versions(&dir, 23).unwrap(), (before, PLAIN));
            Upgrade::apply(&[p]).unwrap();
            assert_eq!(versions(&dir, 23).unwrap(), (5, SEALED));
            assert!(plan(&dir).unwrap().is_none());
            assert!(require_ready(&dir, 24).is_err());
            assert_eq!(
                version(&writer(&dir.join("before-history-0/index.sqlite")).unwrap()).unwrap(),
                PLAIN
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn an_index_of_an_earlier_version_is_not_converted() {
        let dir = fixture("earlier");
        for old in [6, 7] {
            let c = writer(&index(&dir)).unwrap();
            c.pragma_update(None, "user_version", old).unwrap();
            let error = require_ready(&dir, 23).unwrap_err().to_string();
            assert!(error.contains("not converted"), "{error}");
            assert!(!error.contains("unsupported store pair"), "{error}");
            assert!(plan(&dir).is_err());
        }
        assert!(!dir.join("before-history-0").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_index_invalidates_a_rehearsed_copy() {
        let dir = fixture("changed");
        let p = plan(&dir).unwrap().unwrap();
        writer(&index(&dir))
            .unwrap()
            .execute_batch("UPDATE meta SET value=randomblob(8)")
            .unwrap();
        assert!(Upgrade::apply(&[p]).is_err());
        assert_eq!(versions(&dir, 23).unwrap(), (4, PLAIN));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rehearsal_refusal_keeps_the_legacy_pair() {
        let dir = fixture("refusal");
        assert!(Upgrade::prepare(&dir, 23, &[0; 32], |_| Err("wrong network".into())).is_err());
        assert_eq!(versions(&dir, 23).unwrap(), (4, PLAIN));
        fs::remove_dir_all(dir).unwrap();
    }
    fn images(dir: &Path) -> [Vec<u8>; 2] {
        [Settings::in_data_dir(dir).path, index(dir)].map(|p| fs::read(p).unwrap())
    }

    #[test]
    fn selected_inspection_checks_each_layout_without_upgrading() {
        let dir = fixture("inspect");
        let primary = Settings::in_data_dir(&dir).path;
        for (p, i) in [(4, PLAIN), (5, PLAIN), (5, SEALED)] {
            let before = images(&dir);
            let reader = Upgrade::inspect_selected(&dir, 23, &[0; 32]).unwrap();
            assert!(reader.connection().is_readonly("main").unwrap());
            assert_eq!(reader.seal_cursor().unwrap(), (p == 5).then_some(0));
            drop(reader);
            assert_eq!(versions(&dir, 23).unwrap(), (p, i));
            assert_eq!(images(&dir), before);
            assert!(!dir.join("before-history-0").exists());
            if p == 4 {
                step(&primary, 4, 23).unwrap();
            } else if i == PLAIN {
                step(&index(&dir), PLAIN, 23).unwrap();
            }
        }
        assert!(Upgrade::inspect_selected(&dir, 24, &[0; 32]).is_err());
        writer(&index(&dir))
            .unwrap()
            .execute_batch("INSERT INTO meta VALUES('history_rebuild',x'01')")
            .unwrap();
        assert!(Upgrade::inspect_selected(&dir, 23, &[0; 32]).is_err());
        assert!(Upgrade::prepare_selected(&dir, 23, &[0; 32], |_, _| Ok(())).is_err());
        assert!(!dir.join("before-history-0").exists());
        fs::remove_file(index(&dir)).unwrap();
        assert!(Upgrade::inspect_selected(&dir, 23, &[0; 32]).is_ok());
        fs::remove_file(primary).unwrap();
        assert!(Upgrade::inspect_selected(&dir, 23, &[0; 32]).is_err());
        assert!(Upgrade::prepare_selected(&dir, 23, &[0; 32], |_, _| Ok(())).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn selected_inspection_refuses_an_unmatched_index_before_backup() {
        let dir = fixture("inspect-index");
        writer(&index(&dir))
            .unwrap()
            .execute_batch("INSERT INTO blocks(height,id) VALUES(1,zeroblob(32))")
            .unwrap();
        let before = images(&dir);
        let refusal = Upgrade::inspect_selected(&dir, 23, &[0; 32]).unwrap_err();
        assert!(refusal.to_string().contains("index tip differs"));
        assert_eq!(images(&dir), before);
        assert!(!dir.join("before-history-0").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn selected_retry_rechecks_trust_and_revisions_without_stepping_ready_files() {
        let dir = fixture("retry-selected");
        let prepare = || {
            Upgrade::prepare_selected(&dir, 23, &[0; 32], |s, idx| {
                assert_eq!(
                    version(&inspect(idx.unwrap()).unwrap().unwrap()).unwrap(),
                    SEALED
                );
                assert_ne!(s.path, Settings::in_data_dir(&dir).path);
                Database::open_sealing(s, 23)
                    .map(drop)
                    .map_err(|e| e.to_string())
            })
            .unwrap()
            .unwrap()
        };
        Upgrade::apply(&[prepare()]).unwrap();
        assert_eq!(versions(&dir, 23).unwrap(), (5, SEALED));
        // The first upgrade may still be in the WAL. Compare closed images
        // after the same checkpoint the next backup requires.
        for path in [Settings::in_data_dir(&dir).path, index(&dir)] {
            let blocked: i64 = writer(&path)
                .unwrap()
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .unwrap();
            assert_eq!(blocked, 0);
        }
        let ready = images(&dir);
        assert!(plan(&dir).unwrap().is_none());
        let mut checked = false;
        let refusal = Upgrade::prepare_selected(&dir, 23, &[0; 32], |_, _| {
            checked = true;
            Err("anchor changed".into())
        });
        assert!(checked && refusal.is_err());
        Upgrade::apply(&[prepare()]).unwrap();
        assert!(images(&dir) == ready);
        let stale = prepare();
        writer(&index(&dir))
            .unwrap()
            .execute_batch("UPDATE meta SET value=randomblob(8) WHERE key='stream_epoch'")
            .unwrap();
        assert!(Upgrade::apply(&[stale]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
