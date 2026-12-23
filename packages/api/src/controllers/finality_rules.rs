//! The routes of enforced finality (`docs/spec/api.md` sections 4.23 to 4.27):
//! `/finality/stall`, the stall rule's figures at the tip; `/finality/validator`, a validator's seat,
//! ranks, eligibility, jail and pending change; `/finality/evidence`, the `EVIDENCE` recorded
//! against a validator, paged; `/finality/election`, the election check of the tip's round with its
//! ranking, paged; and `/finality/configuration`, the values of the finality rules in force.
//!
//! On a network that does not enforce finality (its first milestone entry does not set
//! `finality.rulesFrom`) the stall, validator and election routes answer the stamp and
//! `enforced: false`, and the evidence route an empty list, which repeating the request does not
//! change. On a network that enforces it the figures come from one committed view of the node
//! through [`crate::views::FinalityRulesSource`]; a node that supplies none, or a view of another
//! tip than the one read, answers `unavailable`, which the client may repeat. The evidence is read
//! from the stored `EVIDENCE` transactions at the tip of the stamp.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use heartwood_crypto::managers::FinalityParameters;
use heartwood_crypto::transactions::json::to_view_body_with;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::Address;
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::controllers::finality::enforced;
use crate::controllers::rounds::first_height;
use crate::controllers::state_read::{ValidatorKey, add_resignation, at_one_tip};
use crate::errors::ApiError;
use crate::render;
use crate::request::{Fields, Paging};
use crate::response::{self, Answer, Reply};
use crate::text;
use crate::views::{EnforcedTip, EvidenceRow, StartRanking};
use heartwood_state::finality::{JailView, contradiction_name};
use heartwood_state::milestone_values::params_at_tip;
use heartwood_state::tally_glue::chain_finality;
use heartwood_state::validators::ValidatorStatus;

/// The members of `/finality/stall` beyond the stamp on a network that enforces finality, in the
/// order the answer writes them.
pub const STALL_MEMBERS: [&str; 4] = [
    "enforced",
    "level",
    "rounds_since_progress",
    "last_finalized_at",
];

/// The members of `/finality/validator` beyond the stamp on a network that enforces finality, in
/// the order the answer writes them. The last is present only during automatic resignation.
pub const VALIDATOR_MEMBERS: [&str; 8] = [
    "enforced",
    "seated",
    "seated_rank",
    "ranking_rank",
    "eligible",
    "jailed",
    "pending_change",
    "resignation",
];

/// The members of `/finality/evidence` beyond the stamp, in the order the answer writes them;
/// `next_offset` only when entries remain.
pub const EVIDENCE_MEMBERS: [&str; 3] = ["evidence", "total_count", "next_offset"];

/// How many accused the evidence route remembers (64 bytes each, about 4 MiB in all).
const ACCUSED_KEPT: usize = 65_536;

/// The accused of each stored `EVIDENCE` transaction the route has read, by transaction id. A
/// stored transaction never changes, so what its bytes name is known for good; a request for one
/// validator then reads the block and decodes the bytes of the rows that are that validator's,
/// and not of every row of the chain. The table stops growing at [`ACCUSED_KEPT`]; a row it does
/// not hold is read as before.
fn accused_table() -> &'static Mutex<HashMap<[u8; 32], [u8; 32]>> {
    static TABLE: OnceLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The accused of the stored transaction `id`, when the route has read it before.
fn accused_known(id: &[u8; 32]) -> Option<[u8; 32]> {
    let table = accused_table()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    table.get(id).copied()
}

/// Remember the accused of the stored transaction `id`.
fn accused_learned(id: [u8; 32], accused: [u8; 32]) {
    let mut table = accused_table()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if table.len() < ACCUSED_KEPT {
        table.insert(id, accused);
    }
}

/// The stored `EVIDENCE` rows the evidence route reads from the view at once.
pub const EVIDENCE_PAGE: usize = 128;

/// The entries of one scan that the page `offset`, `limit` holds, and how many entries the scan
/// saw: the page is kept as the scan goes, so that its size is the page's and not the list's.
#[derive(Debug)]
struct Window {
    from: usize,
    to: usize,
    seen: usize,
    kept: Vec<Value>,
}

impl Window {
    /// The window of `paging`.
    fn of(paging: &Paging) -> Window {
        let (from, count) = paging.bounds();
        Window {
            from,
            to: from.saturating_add(count),
            seen: 0,
            kept: Vec::new(),
        }
    }

    /// The next entry of the list: kept when it is in the window, counted in any case.
    fn push(&mut self, entry: Value) {
        if (self.from..self.to).contains(&self.seen) {
            self.kept.push(entry);
        }
        self.seen = self.seen.saturating_add(1);
    }
}

/// The members of `/finality/election` beyond the stamp on a network that enforces finality, in the
/// order the answer writes them; `ranking`, `total_count` and `next_offset` only when the round's
/// opening block ran the check (and `next_offset` only when entries remain).
pub const ELECTION_MEMBERS: [&str; 8] = [
    "enforced",
    "round",
    "checked",
    "sequence",
    "ranking",
    "total_count",
    "next_offset",
    "change",
];

/// The members of `/finality/configuration` beyond the stamp on a network that enforces finality,
/// including the optional inactivity window. Other networks write the first two only.
pub const CONFIGURATION_MEMBERS: [&str; 11] = [
    "rules_from",
    "rules_from_height",
    "threshold",
    "implied_vote_reach",
    "seats_per_change",
    "election_check_rounds",
    "stall_alert_rounds",
    "stall_pause_rounds",
    "jail_election_checks",
    "withheld_rounds",
    "inactivity_rounds",
];

/// The figures of the tip on a network that enforces finality, with the stamp of that tip: the
/// node's figures must be of the tip the head reads.
fn read_enforced(context: &ApiContext) -> Result<(EnforcedTip, Map<String, Value>), ApiError> {
    let source = context
        .chain
        .finality_rules()
        .ok_or_else(ApiError::unavailable)?;
    let (tip, _) = render::head(context);
    let figures = source.enforced_tip()?.ok_or_else(ApiError::unavailable)?;
    // Figures of another tip are a view caught between two commits: the request may be repeated.
    if figures.tip != tip {
        return Err(ApiError::unavailable());
    }
    let stamp = response::stamp_at(context, tip)?;
    Ok((figures, stamp))
}

/// The stamp and `enforced: false`: the answer of a route of enforced finality on a network that
/// does not enforce it.
fn not_enforced(context: &ApiContext) -> Answer {
    let (tip, _) = render::head(context);
    let mut answer = response::stamp_at(context, tip)?;
    answer.insert("enforced".into(), json!(false));
    Ok(Reply::ok(answer))
}

/// `/finality/stall`.
pub async fn stall(context: &ApiContext, _fields: &Fields) -> Answer {
    if !enforced(context) {
        return not_enforced(context);
    }
    let (figures, mut answer) = read_enforced(context)?;
    let stall = figures.stall;
    answer.insert("enforced".into(), json!(true));
    answer.insert("level".into(), json!(stall.level.name()));
    answer.insert(
        "rounds_since_progress".into(),
        json!(stall.rounds_since_progress),
    );
    answer.insert("last_finalized_at".into(), json!(stall.last_finalized_at));
    Ok(Reply::ok(answer))
}

/// The round-start ranking of the round of `figures`: a node that holds none for that round has a
/// view that is not whole, and the request may be repeated.
fn start_of(figures: &EnforcedTip) -> Result<&StartRanking, ApiError> {
    (figures.start.as_ref())
        .filter(|start| start.round == figures.round.number())
        .ok_or_else(ApiError::unavailable)
}

/// `/finality/validator`.
pub async fn validator(context: &ApiContext, fields: &Fields) -> Answer {
    let key = ValidatorKey::read(context, fields)?;
    if !enforced(context) {
        return at_one_tip(context, || async {
            key.find(context)?;
            not_enforced(context)
        })
        .await;
    }
    let (figures, mut answer) = read_enforced(context)?;
    let record = key.find_in(&figures.validators)?;
    let (account, number) = (record.account, figures.round.number());
    // Jailed exactly while the tip's round is below the jail bound of its last penalty record
    // (`docs/finality.md` 9.3); a validator out of jail but still withheld reads `null`.
    let jailed = (figures.rules.penalty(&account))
        .filter(|_| figures.rules.is_jailed(&account, number))
        .map(|penalty| {
            json!({
                "until_round": penalty.jail_end,
                "withheld_until_round": penalty.withheld_until,
                "evidence_height": penalty.evidence_height,
            })
        });
    let seated = figures.round.seated();
    let seated_rank = seated.iter().position(|held| *held == account);
    let ranked = &start_of(&figures)?.ranked;
    let ranking_rank = ranked.iter().position(|entry| entry.account == account);
    let pending = figures.rules.set_change().pending.as_ref();
    let role = pending.and_then(|change| match account {
        held if held == change.leaving => Some("leaving"),
        held if held == change.entering => Some("entering"),
        _ => None,
    });
    let pending_change = (pending.zip(role))
        .map(|(change, role)| json!({ "election_height": change.election_height, "role": role }));
    answer.insert("enforced".into(), json!(true));
    answer.insert("seated".into(), json!(seated_rank.is_some()));
    let place = |index: Option<usize>| index.map(|index| index.saturating_add(1));
    answer.insert("seated_rank".into(), json!(place(seated_rank)));
    answer.insert("ranking_rank".into(), json!(place(ranking_rank)));
    // Registered, not resigned and not jailed, at the tip.
    let eligible =
        record.status == ValidatorStatus::Active && !figures.rules.is_jailed(&account, number);
    answer.insert("eligible".into(), json!(eligible));
    answer.insert("jailed".into(), json!(jailed));
    answer.insert("pending_change".into(), json!(pending_change));
    let params = params_at_tip(&context.milestones, &figures.round, figures.tip.height);
    add_resignation(&mut answer, &record, params.revoke_delay);
    Ok(Reply::ok(answer))
}

/// `/finality/evidence`. The validator and the page are judged on every network; a network that
/// does not enforce finality takes no `EVIDENCE`, so its list is empty and the store is not read.
pub async fn evidence(context: &ApiContext, fields: &Fields) -> Answer {
    let key = ValidatorKey::read(context, fields)?;
    let paging = fields.paging()?;
    at_one_tip(context, || async {
        let account = key.find(context)?.account;
        let (tip, _) = render::head(context);
        let mut answer = response::stamp_at(context, tip)?;
        let mut window = Window::of(&paging);
        if enforced(context) {
            // The stored rows are read a page at a time and only the entries of the page asked for
            // are kept; the rest of the chain's evidence is counted.
            let mut after = None;
            loop {
                let read = context.state.evidence_rows(after, EVIDENCE_PAGE).await?;
                for row in &read.rows {
                    if let Some(entry) = evidence_entry(context, row, &account).await? {
                        window.push(entry);
                    }
                }
                // A view that names no place beyond the one it was given would be read for ever.
                match read.next {
                    Some(next) if Some(next) > after && !read.rows.is_empty() => after = Some(next),
                    Some(_) => return Err(ApiError::internal()),
                    None => break,
                }
            }
        }
        let total = window.seen;
        let page = window.kept;
        let shown = page.len();
        answer.insert("evidence".into(), Value::from(page));
        paging.finish(&mut answer, shown, total);
        Ok(Reply::ok(answer))
    })
    .await
}

/// The entry of the stored `EVIDENCE` `row` when its accused is `account`: its identifiers, the
/// contradiction its two headers make and the two headers in the view form (section 6.2). The bytes
/// are read under the values of their block; a stored row that does not read as an `EVIDENCE` with
/// a contradiction is a fault of the node.
async fn evidence_entry(
    context: &ApiContext,
    row: &EvidenceRow,
    account: &Address,
) -> Result<Option<Value>, ApiError> {
    // A row known to name another validator costs neither the block nor the decoding.
    if accused_known(&row.id).is_some_and(|accused| accused != *account.as_bytes()) {
        return Ok(None);
    }
    let (block, sealed) =
        (context.chain.history(row.height, None).await?).ok_or_else(ApiError::internal)?;
    let params = render::params_of_stored(context, row.height, block.block.timestamp).await?;
    let transaction = if sealed {
        // The cursor may have advanced since the page was read. Take the bytes from this snapshot.
        let stored = block
            .transactions
            .iter()
            .find(|tx| tx.id == row.id)
            .ok_or_else(ApiError::internal)?;
        let (tx, _) = heartwood_database::sealing::decode_row(
            &stored.bytes,
            &render::rules_in(params, row.height),
        )
        .map_err(|_| ApiError::internal())?;
        if tx.id().0 != row.id {
            return Err(ApiError::internal());
        }
        tx
    } else {
        render::decode(params, row.height, &row.bytes)?
    };
    let operation = &transaction.unsigned().operation;
    let Operation::Evidence(body) = operation else {
        return Err(ApiError::internal());
    };
    accused_learned(row.id, body.accused());
    if body.accused() != *account.as_bytes() {
        return Ok(None);
    }
    let view = to_view_body_with(operation, context.network.hrp, contradiction_name);
    let member = |name: &str| {
        (view.get("object").and_then(|object| object.get(name)))
            .filter(|value| !value.is_null())
            .cloned()
            .ok_or_else(ApiError::internal)
    };
    Ok(Some(json!({
        "transaction_identifier": response::transaction_identifier(&row.id),
        "block_identifier": response::block_identifier(row.height, &block.block.id),
        "kind": member("kind")?,
        "a": member("a")?,
        "b": member("b")?,
    })))
}

/// `/finality/election`. Whether the round's opening block ran the check is read from the rules
/// state the round start left, not remembered: the check runs in a round above the first whose
/// number is a multiple of `finality.electionCheckRounds` when no change is pending after the
/// round start's effect, so a change still pending was recorded before the opening block and one
/// the check recorded names the opening block as its election block.
pub async fn election(context: &ApiContext, fields: &Fields) -> Answer {
    let paging = fields.paging()?;
    if !enforced(context) {
        return not_enforced(context);
    }
    let (figures, mut answer) = read_enforced(context)?;
    let number = figures.round.number();
    let opener = first_height(figures.tip, &figures.round);
    let set_change = figures.rules.set_change();
    let pending = set_change.pending.as_ref();
    let change = pending.filter(|change| change.election_height == opener);
    let params = params_at_tip(&context.milestones, &figures.round, figures.tip.height);
    let cadence = FinalityParameters::of(params).election_check_rounds;
    let checked = number > 1
        && number.checked_rem(cadence) == Some(0)
        && (pending.is_none() || change.is_some());
    answer.insert("enforced".into(), json!(true));
    answer.insert("round".into(), json!(number));
    answer.insert("checked".into(), json!(checked));
    answer.insert("sequence".into(), json!(set_change.sequence));
    if checked {
        let start = start_of(&figures)?;
        let (from, to) = paging.window(start.ranked.len());
        let hrp = context.network.hrp;
        let page: Vec<Value> = (start.ranked.iter().zip(start.eligible.iter()))
            .skip(from)
            .take(to.saturating_sub(from))
            .map(|(entry, eligible)| {
                json!({
                    "address": text::address_text(&entry.account, hrp),
                    "eligible": eligible,
                    "seated": figures.round.seated().contains(&entry.account),
                })
            })
            .collect();
        let shown = page.len();
        answer.insert("ranking".into(), Value::from(page));
        paging.finish(&mut answer, shown, start.ranked.len());
    }
    let change = change.map(|change| {
        json!({
            "election_height": change.election_height,
            "leaving": text::address_text(&change.leaving, context.network.hrp),
            "entering": text::address_text(&change.entering, context.network.hrp),
        })
    });
    answer.insert("change".into(), json!(change));
    Ok(Reply::ok(answer))
}

/// `/finality/configuration` at the stamped tip, including the values of its actual round opener.
pub async fn configuration(context: &ApiContext, _fields: &Fields) -> Answer {
    let (tip, round) = render::head(context);
    if context.chain.tip() != tip {
        return Err(ApiError::unavailable());
    }
    let mut answer = response::stamp_at(context, tip)?;
    let enforced = enforced(context);
    let height = (context.milestones.entries().first())
        .filter(|_| enforced)
        .map(|entry| entry.height);
    answer.insert("rules_from".into(), json!(enforced));
    answer.insert("rules_from_height".into(), json!(height));
    if !enforced {
        return Ok(Reply::ok(answer));
    }
    // The tally's own constants: a network that enforces finality lifts the fields, so it has them.
    let tally = chain_finality(&context.milestones)
        .map_err(|_| ApiError::internal())?
        .ok_or_else(ApiError::internal)?;
    let params = params_at_tip(&context.milestones, &round, tip.height);
    let values = FinalityParameters::of(params);
    answer.insert("threshold".into(), json!(tally.threshold));
    answer.insert("implied_vote_reach".into(), json!(tally.reach));
    answer.insert("seats_per_change".into(), json!(tally.seats_per_change));
    answer.insert(
        "election_check_rounds".into(),
        json!(values.election_check_rounds),
    );
    answer.insert(
        "stall_alert_rounds".into(),
        json!(values.stall_alert_rounds),
    );
    answer.insert(
        "stall_pause_rounds".into(),
        json!(values.stall_pause_rounds),
    );
    answer.insert(
        "jail_election_checks".into(),
        json!(values.jail_election_checks),
    );
    answer.insert("withheld_rounds".into(), json!(values.withheld_rounds));
    if let Some(rounds) = params.inactivity_rounds {
        answer.insert("inactivity_rounds".into(), json!(rounds));
    }
    Ok(Reply::ok(answer))
}

#[cfg(test)]
mod tests;
