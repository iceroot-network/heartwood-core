//! Registered names at one indexed block (indexer.md section 2.23).

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use heartwood_crypto::transactions::types::Operation;
use rusqlite::Connection;
use serde_json::{Value, json};

use super::request::Fields;
use super::search::{corrupt, read_at};
use super::{Answer, ApiError, Context, render, sharing, text};
use crate::writer::Tip;

#[derive(Debug, Clone)]
pub(crate) struct Record {
    holder: [u8; 32],
    registered: u32,
    validator: bool,
}

pub(crate) type Registry = BTreeMap<String, Record>;

/// The most registries a reader keeps.
const REGISTRIES: usize = 4;

/// The registries a reader keeps, by the block they are as of, the most recently read first.
pub(crate) type Registries = Vec<(Tip, Arc<Registry>)>;

// Only the two name operations need decoding. The index already resolves validator registrations
// that keep an existing name. Each arm walks its own index in chain order, including claims in the
// same block. No index rebuild or second source of truth is needed on upgrade.
fn advance(
    context: &Context,
    db: &Connection,
    names: &mut Registry,
    after: u32,
    end: u32,
) -> Result<(), ApiError> {
    let mut query = db.prepare(
        "SELECT height, position, address, name, NULL FROM validator_registrations
         WHERE height > ?1 AND height <= ?2
         UNION ALL
         SELECT o.height, o.position, o.address, NULL, t.bytes FROM operations o
         JOIN transactions t USING (height, position)
         WHERE o.type = 'NAME_REGISTER' AND o.height > ?1 AND o.height <= ?2
         UNION ALL
         SELECT o.height, o.position, o.address, NULL, t.bytes FROM operations o
         JOIN transactions t USING (height, position)
         WHERE o.type = 'NAME_CLAIM' AND o.height > ?1 AND o.height <= ?2
         ORDER BY 1, 2",
    )?;
    let mut rows = query.query([after, end])?;
    while let Some(row) = rows.next()? {
        let height = row.get(0)?;
        let holder = row.get(2)?;
        let validator: Option<String> = row.get(3)?;
        let (name, validator) = match validator {
            Some(name) => (name, true),
            None => {
                let tx = if context.reader.activation.is_some() {
                    crate::sealing::Body::read(db, height, &context.milestones)?
                        .row(row.get(1)?)?
                        .tx
                        .clone()
                } else {
                    render::decode(context, db, height, &row.get::<_, Vec<u8>>(4)?)?
                };
                match &tx.unsigned().operation {
                    Operation::NameRegister(name) => (name.clone(), false),
                    Operation::NameClaim(claim) => (claim.name.clone(), false),
                    _ => return Err(corrupt("a name operation")),
                }
            }
        };
        // The first registration fixes the height. A claim gives the name to the sender,
        // and once a validator holds a name it can never move.
        let record = names.entry(name).or_insert(Record {
            holder,
            registered: height,
            validator,
        });
        record.holder = holder;
        record.validator = validator;
    }
    Ok(())
}

/// The registry as of the block `at`: the one the reader keeps for it, or one built from the newest
/// kept registry below it on the same chain (from nothing when there is none) and then kept. The
/// lock is held only to look up and to keep: a build runs without it, so other name reads do not
/// wait for it, and keeping an older block's registry never drops a newer one.
fn registry_at(context: &Context, db: &Connection, at: Tip) -> Result<Arc<Registry>, ApiError> {
    let names = &context.reader.names;
    let kept: Registries = names.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let built = match kept.iter().find(|(tip, _)| *tip == at) {
        Some((_, registry)) => Arc::clone(registry),
        None => {
            // A rewind or a replaced block is not a base: the kept block must be on `at`'s chain.
            let mut base: Option<&(Tip, Arc<Registry>)> = None;
            for entry in &kept {
                let newer = base.is_none_or(|(tip, _)| entry.0.height > tip.height);
                if entry.0.height < at.height
                    && newer
                    && read_at(db, at, entry.0.height)? == entry.0
                {
                    base = Some(entry);
                }
            }
            let (after, mut registry) = match base {
                Some((tip, registry)) => (tip.height, Registry::clone(registry)),
                None => (0, Registry::new()),
            };
            advance(context, db, &mut registry, after, at.height)?;
            Arc::new(registry)
        }
    };
    let mut cache = names.lock().unwrap_or_else(PoisonError::into_inner);
    cache.retain(|(tip, _)| *tip != at);
    cache.insert(0, (at, Arc::clone(&built)));
    // Drop the least recently read, but never the newest block's registry.
    while cache.len() > REGISTRIES {
        let newest = cache.iter().map(|(tip, _)| tip.height).max().unwrap_or(0);
        let Some(last) = cache.iter().rposition(|(tip, _)| tip.height != newest) else {
            break;
        };
        cache.remove(last);
    }
    Ok(built)
}

/// `/name/list`. Keep a few ordered registries per reader, independent of requested pages and prefixes.
pub fn list(context: &Context, fields: &Fields) -> Answer {
    let prefix = fields.text("prefix")?;
    if let Some(value) = prefix {
        text::parse_name(value, "prefix")?;
    }
    let prefix = prefix.unwrap_or_default();
    let page = fields.paging()?;
    context.read_tip(|db, tip| {
        let at = sharing::read_block(db, tip, fields)?;
        let names = registry_at(context, db, at)?;
        let matching = names
            .range(prefix.to_owned()..)
            .take_while(|(name, _)| name.starts_with(prefix));
        let total = if prefix.is_empty() {
            names.len()
        } else {
            matching.clone().count()
        };
        let (first, last) = page.window(total);
        let list: Vec<_> = matching
            .take(last)
            .skip(first)
            .map(|(name, record)| {
                json!({
                    "name": name,
                    "holder": render::address(context, &record.holder),
                    "registration_height": record.registered,
                    "validator": record.validator,
                })
            })
            .collect();
        let mut answer = render::stamp(context, at);
        page.finish(&mut answer, list.len(), total);
        answer.insert("names".into(), Value::Array(list));
        Ok(answer)
    })
}

/// The blocks whose registries the reader keeps, newest first.
#[cfg(test)]
fn cached_heights(context: &Context) -> Vec<u32> {
    let cache = context
        .reader
        .names
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    cache.iter().map(|(tip, _)| tip.height).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealing::tests::support::{BlockSpec, Fixture, actor, sign};

    /// Three blocks, each registering one name.
    fn fixture(name: &str) -> Fixture {
        let mut fixture = Fixture::new(name);
        let producer = actor();
        let val = *producer.address.as_bytes();
        fixture.push(&BlockSpec::new(1, val, Vec::new()));
        for (height, name) in [(2, "alba"), (3, "alder"), (4, "alpine")] {
            let holder = actor();
            let register = sign(&holder, &holder.secret, 1, 0, "", |b| {
                b.name_register(name).unwrap()
            });
            fixture.push(&BlockSpec::new(height, val, vec![register]));
        }
        fixture
    }

    fn total(fixture: &Fixture, body: Value) -> u64 {
        let reply = fixture.ask("/name/list", body);
        assert_eq!(reply.status, 200, "{}", reply.body);
        reply.body["total_count"].as_u64().unwrap()
    }

    #[test]
    fn a_pinned_older_page_keeps_the_registry_of_the_newer_block() {
        let fixture = fixture("names-pinned");
        let context = &fixture.context;
        assert_eq!(total(&fixture, json!({})), 3);
        assert_eq!(cached_heights(context), [4]);
        // A client still paging at block 2 gets that block's names, and the registry of the tip
        // stays for the next tip read.
        assert_eq!(
            total(&fixture, json!({ "block_identifier": { "index": 2 } })),
            1
        );
        assert!(
            cached_heights(context).contains(&4),
            "{:?}",
            cached_heights(context)
        );
        assert!(
            cached_heights(context).contains(&2),
            "{:?}",
            cached_heights(context)
        );
        // Both are read again from what the reader kept: neither is built again.
        let kept = || context.reader.names.lock().unwrap().clone();
        let before = kept();
        assert_eq!(total(&fixture, json!({})), 3);
        assert_eq!(
            total(&fixture, json!({ "block_identifier": { "index": 2 } })),
            1
        );
        let after = kept();
        assert_eq!(after.len(), before.len());
        for (tip, registry) in &after {
            let (_, earlier) = before.iter().find(|(old, _)| old == tip).unwrap();
            assert!(
                Arc::ptr_eq(registry, earlier),
                "block {} was built again",
                tip.height
            );
        }
    }

    #[test]
    fn the_reader_keeps_a_bounded_number_of_registries() {
        let fixture = fixture("names-bounded");
        for height in [1_u32, 2, 3, 4, 1, 2, 3, 4] {
            let body = json!({ "block_identifier": { "index": height } });
            assert_eq!(total(&fixture, body), u64::from(height - 1));
        }
        let kept = cached_heights(&fixture.context);
        assert!(kept.len() <= REGISTRIES, "{kept:?}");
        assert!(kept.contains(&4), "{kept:?}");
    }
}
