//! The routes and members of the asset release over in-memory views (`docs/spec/api.md` 4.4, 4.5,
//! 4.12, 4.19 and 4.29): what a network where the layer is not in force answers, byte for byte as
//! before, and what a network where it is answers.

use std::sync::Arc;

use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals, MetadataRef, MetadataUri};
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::{Address, Amount, AssetId, Hrp, Name};
use heartwood_state::accounts::Account;
use heartwood_state::assets::record::{AssetRecord, Authorities, AuthoritySlot};
use heartwood_state::supply::{RootCounters, SupplyCounters};
use serde_json::{Value, json};

use crate::context::ApiContext;
use crate::errors::ApiError;
use crate::plugins::rate_limit::ClientKey;
use crate::request::Fields;
use crate::response::Body;
use crate::routes::{ROUTES, dispatch, served_now};
use crate::server::ApiConfig;
use crate::testkit::{EmptyPool, NoPeers, OneBlockChain, StillClock};
use crate::views::{
    AssetCreated, AssetPage, AssetQuery, BoxFuture, ExitPage, ExitRow, LockEvent, LockKind,
    LockPage, LockQuery, LockRecord, LockRole, LockState, PoolView, Ranking, Read, StateView,
    Submitter, VoterPage,
};
use heartwood_pool::{BatchResult, Entry, VersionEntry};
use heartwood_state::names::NameRecord;

const GOLD: [u8; 32] = [0xa9; 32];
const SILVER: [u8; 32] = [0xb1; 32];

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn record(id: [u8; 32], name: &str, symbol: &str, holder: u8) -> AssetRecord {
    AssetRecord {
        id: AssetId::from_bytes(id),
        name: AssetName::parse(name.as_bytes()).expect("a name"),
        symbol: AssetSymbol::parse(symbol.as_bytes()).expect("a symbol"),
        decimals: Decimals::new(2).expect("decimals"),
        metadata: (holder == 1).then(|| MetadataRef {
            uri: MetadataUri::parse(b"https://example.org/gold.json").expect("a uri"),
            content_hash: [7; 32],
        }),
        authorities: Authorities {
            asset: match holder {
                1 => AuthoritySlot::Held {
                    holder: address(1),
                    pending: Some(address(2)),
                },
                _ => AuthoritySlot::Renounced,
            },
        },
    }
}

/// A state: ROOT, and two native assets when the layer is present.
struct World {
    layer: bool,
    locks: Vec<LockRecord>,
}

impl World {
    fn counters(&self, asset: &AssetId) -> Option<SupplyCounters> {
        if asset.is_root() {
            return Some(SupplyCounters {
                issued: Amount::new(100),
                burned: Amount::new(10),
                migrated_out: Amount::ZERO,
                hosted: Amount::new(90),
                root: Some(RootCounters::default()),
            });
        }
        let known = [GOLD, SILVER].contains(asset.as_bytes());
        (self.layer && known).then(|| SupplyCounters {
            issued: Amount::new(1_000),
            burned: Amount::new(1),
            migrated_out: Amount::new(5),
            hosted: Amount::new(994),
            root: None,
        })
    }
}

impl StateView for World {
    fn account(&self, _address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        Box::pin(async { Ok(None) })
    }
    fn name(&self, _name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        Box::pin(async { Ok(None) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        let mut all = vec![AssetId::ROOT];
        if self.layer {
            // Not in order: the route orders them.
            all.push(AssetId::from_bytes(SILVER));
            all.push(AssetId::from_bytes(GOLD));
        }
        Box::pin(async move { Ok(all) })
    }
    fn supply(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        let found = self.counters(&asset);
        Box::pin(async move { Ok(found) })
    }
    fn voters(&self, _name: Name, _offset: usize, _limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        Box::pin(async { Ok(VoterPage::default()) })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        Box::pin(async { Ok(Arc::new(Ranking::default())) })
    }
    fn attestation(&self, _account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        Box::pin(async { Ok(None) })
    }
    fn asset_layer(&self) -> BoxFuture<'_, Read<bool>> {
        let layer = self.layer;
        Box::pin(async move { Ok(layer) })
    }
    fn asset_record(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetRecord>>> {
        let found = match (self.layer, *asset.as_bytes()) {
            (true, GOLD) => Some(record(GOLD, "Gold", "GLD", 1)),
            (true, SILVER) => Some(record(SILVER, "Silver", "SLV", 0)),
            _ => None,
        };
        Box::pin(async move { Ok(found) })
    }
    fn asset_created(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetCreated>>> {
        let found = match *asset.as_bytes() {
            GOLD => Some(AssetCreated {
                transaction_id: [0x11; 32],
                height: 4,
                creator: address(1),
            }),
            SILVER => Some(AssetCreated {
                transaction_id: [0x12; 32],
                height: 5,
                creator: address(3),
            }),
            _ => None,
        };
        Box::pin(async move { Ok(found) })
    }
    fn asset_exits(
        &self,
        asset: AssetId,
        offset: usize,
        limit: usize,
    ) -> BoxFuture<'_, Read<ExitPage>> {
        let rows: Vec<ExitRow> = match *asset.as_bytes() {
            GOLD => (0..3_u8)
                .map(|n| ExitRow {
                    transaction_id: [0x20 + n; 32],
                    height: 6 + u32::from(n),
                    sender: address(1),
                    amount: u128::from(n) + 1,
                    memo: b"dest:abc".to_vec(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let total = rows.len();
        let page = rows.into_iter().skip(offset).take(limit).collect();
        Box::pin(async move { Ok(ExitPage { rows: page, total }) })
    }
    fn asset_locked(&self, asset: AssetId) -> BoxFuture<'_, Read<u128>> {
        let held: u128 = self
            .locks
            .iter()
            .filter(|lock| lock.asset == asset && lock.state == LockState::Open)
            .map(|lock| lock.amount)
            .sum();
        Box::pin(async move { Ok(held) })
    }
    fn lock(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<LockRecord>>> {
        let found = self.locks.iter().find(|lock| lock.id == id).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn account_locks(&self, query: LockQuery) -> BoxFuture<'_, Read<LockPage>> {
        let mut rows: Vec<(LockRole, LockRecord)> = Vec::new();
        let count_scan = |rows: usize| {
            // The node's read of a page takes every row up to the end of the page from the index.
            let read = query.offset.saturating_add(query.limit).min(rows);
            LOCK_ROWS_READ.with(|total| total.set(total.get() + read));
        };
        for lock in self
            .locks
            .iter()
            .filter(|lock| lock.state == LockState::Open)
        {
            let htlc = matches!(lock.kind, LockKind::Htlc { .. });
            if query.htlc.is_some_and(|wanted| wanted != htlc) {
                continue;
            }
            for (role, who) in [
                (LockRole::Sender, lock.sender),
                (LockRole::Recipient, lock.recipient),
            ] {
                if who == query.address && query.role.is_none_or(|wanted| wanted == role) {
                    rows.push((role, lock.clone()));
                }
            }
        }
        rows.sort_by_key(|(_, lock)| lock.id);
        let total = rows.len();
        count_scan(total);
        let page = rows
            .into_iter()
            .skip(query.offset)
            .take(query.limit)
            .collect();
        Box::pin(async move { Ok(LockPage { rows: page, total }) })
    }
}

thread_local! {
    /// The index rows the state view of the tests has read for pages of locks on this thread.
    static LOCK_ROWS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn open_lock(id: u8, kind: LockKind, sender: u8, recipient: u8) -> LockRecord {
    LockRecord {
        id: [id; 32],
        kind,
        asset: AssetId::from_bytes(GOLD),
        amount: 100,
        sender: address(sender),
        recipient: address(recipient),
        state: LockState::Open,
        created: LockEvent {
            transaction_id: [id; 32],
            height: 3,
        },
        closed: None,
        secret: None,
    }
}

/// The milestone entry of a network with the asset release on or off.
fn entry(features: bool) -> Value {
    let mut entry = json!({
        "height": 1, "activeValidators": 1, "blockTime": 8,
        "dynamicFees.minFee": "31250000000000",
        "dynamicFees.witnessAllowance": { "ml-dsa-65": 3000 },
        "dynamicFees.addonBytes": {
            "transfer": 85, "assetCreate": 2_400_000, "assetMetadataUpdate": 32_000,
            "authorityPropose": 32_000, "authorityAccept": 32_000, "authorityCancel": 32_000,
            "authorityRenounce": 32_000, "timeLockTransfer": 32_000, "timeLockClaim": 0,
            "htlcLock": 32_000, "htlcClaim": 0, "htlcRefund": 0, "swap": 0, "assetExit": 0,
        },
        "feeBasisPoints": 9000,
        "burn.minimumAmount": "20000000000000000",
        "block.maxTransactionBytes": 32768,
    });
    if features {
        let object = entry.as_object_mut().expect("an object");
        for (key, value) in [
            ("seedbed.assets", json!(true)),
            ("seedbed.timeLocks", json!(true)),
            ("seedbed.htlc", json!(true)),
            ("seedbed.swaps", json!(true)),
            ("timeLocks.maxEntries", json!(256)),
            ("timeLocks.minEntryWholeUnits", json!(1)),
            ("htlc.minLockBlocks", json!(10)),
            ("finality.rulesFrom", json!(true)),
            ("finality.fieldsFrom", json!(true)),
            ("finality.roundsBySlot", json!(true)),
        ] {
            object.insert(key.into(), value);
        }
    }
    entry
}

fn context(features: bool, layer: bool, locks: Vec<LockRecord>) -> Arc<ApiContext> {
    context_over(features, Arc::new(World { layer, locks }))
}

fn context_over(features: bool, state: Arc<dyn StateView>) -> Arc<ApiContext> {
    context_pooled(features, state, Arc::new(EmptyPool))
}

/// An empty pool whose log of evictions holds one transaction.
struct DroppedPool {
    id: [u8; 32],
    code: &'static str,
}

impl PoolView for DroppedPool {
    fn by_arrival(
        &self,
        _offset: usize,
        _limit: usize,
    ) -> BoxFuture<'_, Read<(Vec<[u8; 32]>, usize)>> {
        Box::pin(async { Ok((Vec::new(), 0)) })
    }
    fn get(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        Box::pin(async { Ok(None) })
    }
    fn highest_nonce(&self, _sender: Address) -> BoxFuture<'_, Read<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }
    fn dropped(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<String>>> {
        let found = (id == self.id).then(|| self.code.to_owned());
        Box::pin(async move { Ok(found) })
    }
}

impl Submitter for DroppedPool {
    fn max_per_request(&self) -> usize {
        40
    }
    fn submit(&self, _client: ClientKey, _entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        Box::pin(async { Ok(BatchResult::default()) })
    }
    fn confirmed(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async { Ok(false) })
    }
}

fn context_pooled<P>(features: bool, state: Arc<dyn StateView>, pool: Arc<P>) -> Arc<ApiContext>
where
    P: PoolView + Submitter + 'static,
{
    let network = Network::load(
        &json!({
            "name": "iceroot-devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .expect("the network loads");
    let text = json!({ "milestones": [entry(features)] }).to_string();
    let milestones = Milestones::load_seedbed(&text, Hrp::Tice, 27_668)
        .unwrap_or_else(|error| panic!("the milestones load: {error}"));
    Arc::new(ApiContext {
        config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
        network: Arc::new(network),
        milestones: Arc::new(milestones),
        software_version: env!("CARGO_PKG_VERSION").into(),
        release: None,
        chain: Arc::new(OneBlockChain::new()),
        state,
        pool: Arc::clone(&pool) as Arc<dyn PoolView>,
        submitter: pool,
        peers: Arc::new(NoPeers),
        clock: Arc::new(StillClock(1_000_000)),
    })
}

/// Call the route `path` as the server does: the route is not found where it is not served.
fn call(context: &ApiContext, path: &str, mut body: Value) -> Result<Value, ApiError> {
    let spec = ROUTES
        .iter()
        .find(|spec| spec.path == path)
        .unwrap_or_else(|| panic!("no route {path}"));
    if !served_now(context, spec.route) {
        return Err(ApiError::new(crate::errors::ApiCode::RouteNotFound));
    }
    body["network_identifier"] = json!({ "blockchain": "iceroot", "network": "iceroot-devnet" });
    let fields = Fields::from_value(body)?;
    let reply = block_on(dispatch(
        context,
        spec,
        &fields,
        ClientKey::V4(std::net::Ipv4Addr::UNSPECIFIED),
    ))?;
    match reply.body {
        Body::Json(value) => Ok(value),
        Body::Text(text) => Ok(Value::from(text)),
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(future)
}

fn refusal(error: &ApiError) -> (u16, Option<String>) {
    (
        error.code.entry().code,
        error
            .details
            .get("refusal")
            .and_then(Value::as_str)
            .map(str::to_owned),
    )
}

#[test]
fn a_network_without_the_release_answers_as_before() {
    let context = context(false, false, Vec::new());
    // The new routes do not exist.
    for path in ["/asset/exits", "/lock", "/account/locks"] {
        let error = call(&context, path, json!({})).expect_err("not a route");
        assert_eq!(error.code.entry().code, 5001, "{path}");
    }
    // The filters are unknown fields.
    for filter in ["creator", "symbol", "holder", "pending"] {
        let mut body = json!({});
        body[filter] = json!("x");
        let error = call(&context, "/asset/list", body).expect_err("refused");
        assert_eq!(refusal(&error).0, 1000, "{filter}");
        assert_eq!(error.details.get("refusal"), Some(&json!("unknown_field")));
    }
    // ROOT alone, with the members of the release before.
    let list = call(&context, "/asset/list", json!({})).expect("answers");
    let assets = list["assets"].as_array().expect("a list");
    assert_eq!(assets.len(), 1);
    let root = assets[0].as_object().expect("an object");
    let members: Vec<&str> = root.keys().map(String::as_str).collect();
    assert_eq!(members, ["currency", "counters", "supply", "root"]);
    // No type of the asset group, no extra error, no `seedbed` member, no `units` field.
    let options = call(&context, "/network/options", json!({})).expect("answers");
    assert_eq!(
        options["allow"]["operation_types"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(options["allow"]["errors"].as_array().unwrap().len(), 24);
    let configuration = call(&context, "/network/configuration", json!({})).expect("answers");
    assert!(configuration.get("seedbed").is_none());
    let fees = call(
        &context,
        "/network/fees",
        json!({ "estimates": [{ "operation": "TRANSFER", "size": 100, "signatures": 1, "units": 1 }] }),
    )
    .expect_err("refused");
    assert_eq!(fees.details.get("refusal"), Some(&json!("unknown_field")));
}

#[test]
fn the_asset_list_orders_filters_and_shows_the_members_of_the_layer() {
    let context = context(true, true, Vec::new());
    let list = call(&context, "/asset/list", json!({})).expect("answers");
    let ids: Vec<&str> = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["currency"]["metadata"]["asset_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [&"00".repeat(32), &"a9".repeat(32), &"b1".repeat(32)]);
    assert_eq!(list["total_count"], 3);
    let root = &list["assets"][0];
    assert_eq!(root["name"], "Root");
    assert_eq!(root["supply_policy"], "protocol");
    assert_eq!(root["authorities"], json!({ "asset": "protocol" }));
    assert_eq!(root["metadata"], Value::Null);
    assert_eq!(root["locked"], "0");
    assert!(root.get("created").is_none());
    assert!(root.get("root").is_some());
    let gold = &list["assets"][1];
    assert_eq!(gold["currency"]["symbol"], "GLD");
    assert_eq!(gold["currency"]["decimals"], 2);
    assert_eq!(gold["name"], "Gold");
    assert_eq!(gold["supply_policy"], "fixed");
    assert_eq!(gold["supply"], "994");
    assert_eq!(gold["counters"]["migrated_out"], "5");
    assert_eq!(
        gold["metadata"],
        json!({ "uri": "https://example.org/gold.json", "content_hash": "07".repeat(32) })
    );
    assert_eq!(
        gold["authorities"]["asset"]["pending"]
            .as_str()
            .map(str::len),
        Some(63)
    );
    assert_eq!(gold["created"]["height"], 4);
    let silver = &list["assets"][2];
    assert_eq!(silver["authorities"], json!({ "asset": "renounced" }));
    assert_eq!(silver["metadata"], Value::Null);
    // The served document's `Asset` has every member an answer of the layer carries, and no other.
    let document: Value = serde_json::from_str(include_str!("../assets/api.json")).expect("schema");
    let described: std::collections::BTreeSet<&str> =
        document["components"]["schemas"]["Asset"]["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .map(String::as_str)
            .collect();
    let answered: std::collections::BTreeSet<&str> = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|asset| asset.as_object().unwrap().keys().map(String::as_str))
        .collect();
    assert_eq!(described, answered);

    // The filters.
    let document: Value = serde_json::from_str(include_str!("../assets/api.json")).expect("schema");
    let filters = &document["components"]["schemas"]["AssetListRequest"]["properties"];
    let mut request = json!({});
    for (field, shape) in filters.as_object().expect("properties") {
        if field == "symbol" && shape["type"] == "string" {
            request[field] = json!("SLV");
        }
    }
    let by_symbol = call(&context, "/asset/list", request).expect("answers");
    assert_eq!(by_symbol["total_count"], 1);
    assert_eq!(by_symbol["assets"][0]["currency"]["symbol"], "SLV");
    let hrp = Hrp::Tice;
    let creator = address(3).to_text(hrp);
    let by_creator = call(&context, "/asset/list", json!({ "creator": creator })).expect("answers");
    assert_eq!(by_creator["total_count"], 1);
    assert_eq!(by_creator["assets"][0]["currency"]["symbol"], "SLV");
    let none = call(
        &context,
        "/asset/list",
        json!({ "symbol": "ROOT", "creator": address(3).to_text(hrp) }),
    )
    .expect("answers");
    assert_eq!(none["total_count"], 0);
    let holder = address(1).to_text(hrp);
    let pending = address(2).to_text(hrp);
    for (filters, expected) in [
        (json!({"holder":holder}), 1),
        (json!({"pending":pending}), 1),
        (json!({"holder":holder,"pending":pending,"symbol":"GLD"}), 1),
        (json!({"holder":pending}), 0),
        (json!({"pending":holder}), 0),
        (json!({"holder":holder,"pending":holder}), 0),
        (json!({"pending":pending,"creator":creator}), 0),
        (json!({"holder":holder,"symbol":"ROOT"}), 0),
        (json!({"holder":holder,"symbol":"SLV"}), 0),
    ] {
        let page = call(&context, "/asset/list", filters.clone()).expect("answers");
        assert_eq!(page["total_count"], expected, "{filters}");
        if expected == 1 {
            assert_eq!(&page["assets"][0], gold);
        }
    }
    // A paged window.
    let page = call(&context, "/asset/list", json!({ "offset": 1, "limit": 1 })).expect("answers");
    assert_eq!(page["assets"].as_array().unwrap().len(), 1);
    assert_eq!(page["next_offset"], 2);
    // Malformed filters.
    let bad = call(&context, "/asset/list", json!({ "symbol": "gld" })).expect_err("refused");
    assert_eq!(refusal(&bad), (1000, Some("invalid_asset_symbol".into())));
    for field in ["creator", "holder", "pending"] {
        let bad = call(&context, "/asset/list", json!({field: "tice1nope"})).expect_err("refused");
        assert_eq!(refusal(&bad).0, 1000);
    }
}

#[test]
fn one_asset_and_its_exits() {
    let context = context(true, true, Vec::new());
    let gold = "a9".repeat(32);
    let one = call(&context, "/asset", json!({ "asset_id": gold })).expect("answers");
    assert_eq!(one["asset"]["name"], "Gold");
    let missing =
        call(&context, "/asset", json!({ "asset_id": "cc".repeat(32) })).expect_err("absent");
    assert_eq!(missing.code.entry().code, 2004);

    let exits = call(&context, "/asset/exits", json!({ "asset_id": gold })).expect("answers");
    assert_eq!(exits["migrated_out"], "5");
    assert_eq!(exits["total_count"], 3);
    assert_eq!(
        exits["exits"][0]["memo"],
        json!({ "text": "dest:abc", "hex": "646573743a616263" })
    );
    assert_eq!(exits["exits"][0]["height"], 6);
    assert_eq!(
        exits["note"],
        "the chain does not check the memo or the destination"
    );
    let page = call(
        &context,
        "/asset/exits",
        json!({ "asset_id": gold, "offset": 2, "limit": 5 }),
    )
    .expect("answers");
    assert_eq!(page["exits"].as_array().unwrap().len(), 1);
    assert!(page.get("next_offset").is_none());
    // An asset with no exit, and ROOT: a normal answer.
    let none = call(
        &context,
        "/asset/exits",
        json!({ "asset_id": "b1".repeat(32) }),
    )
    .expect("answers");
    assert_eq!(none["exits"], json!([]));
    let root = call(
        &context,
        "/asset/exits",
        json!({ "asset_id": "00".repeat(32) }),
    )
    .expect("answers");
    assert_eq!(root["exits"], json!([]));
    assert_eq!(root["migrated_out"], "0");
    assert_eq!(root["total_count"], 0);
    assert_eq!(root["note"], "ROOT never exits (root_cannot_exit)");
    let unknown = call(
        &context,
        "/asset/exits",
        json!({ "asset_id": "cc".repeat(32) }),
    )
    .expect_err("absent");
    assert_eq!(unknown.code.entry().code, 2004);
}

#[test]
fn the_lists_and_the_configuration_carry_the_release_where_it_is_in_force() {
    let context = context(true, true, Vec::new());
    let options = call(&context, "/network/options", json!({})).expect("answers");
    let types: Vec<&str> = options["allow"]["operation_types"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(types.len(), 14 + 13 + 3);
    let at = |name: &str| types.iter().position(|kind| *kind == name).expect(name);
    assert!(at("SHARE_DECLARE") < at("ASSET_CREATE"));
    assert_eq!(at("ASSET_EXIT"), at("ASSET_CREATE") + 12);
    assert!(at("ASSET_EXIT") < at("FEE"));
    let errors = options["allow"]["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 25);
    assert_eq!(errors[15]["message"], "lock_not_found");
    assert_eq!(errors[15]["code"], 2006);
    assert_eq!(
        options["metadata"]["operations"].as_array().unwrap().len(),
        14 + 13
    );

    let configuration = call(&context, "/network/configuration", json!({})).expect("answers");
    assert_eq!(
        configuration["seedbed"],
        json!({ "assets": true, "time_locks": true, "htlc": true, "swaps": true })
    );
    assert_eq!(configuration["milestone"]["timeLocks.maxEntries"], 256);

    // The fees: the asset group's names, and units on an estimate.
    let fees = call(
        &context,
        "/network/fees",
        json!({ "estimates": [
            { "operation": "TIME_LOCK_TRANSFER", "size": 7561, "signatures": 2, "units": 16 },
            { "operation": "TIME_LOCK_TRANSFER", "size": 6781, "signatures": 2 },
            { "operation": "ASSET_EXIT", "size": 3428, "signatures": 1 },
        ] }),
    )
    .expect("answers");
    assert_eq!(fees["fees"]["add_on_bytes"]["ASSET_CREATE"], 2_400_000);
    assert_eq!(fees["fees"]["add_on_bytes"]["SWAP"], 0);
    // assets.md section 8: the fee units of two examples.
    assert_eq!(fees["estimates"][0]["fee_units"], 512_781);
    assert_eq!(fees["estimates"][0]["units"], 16);
    assert_eq!(fees["estimates"][1]["fee_units"], 32_391);
    assert!(fees["estimates"][1].get("units").is_none());
    assert_eq!(fees["estimates"][2]["fee_units"], 214);
    // More units than a transfer may have, and a unit count for a type with one.
    for bad in [
        json!({ "operation": "TIME_LOCK_TRANSFER", "size": 100, "signatures": 1, "units": 257 }),
        json!({ "operation": "TIME_LOCK_TRANSFER", "size": 100, "signatures": 1, "units": 0 }),
        json!({ "operation": "ASSET_EXIT", "size": 100, "signatures": 1, "units": 2 }),
    ] {
        let error =
            call(&context, "/network/fees", json!({ "estimates": [bad] })).expect_err("refused");
        assert_eq!(error.details.get("refusal"), Some(&json!("bad_number")));
    }
}

#[test]
fn a_swap_estimate_takes_the_offer_signatures_too() {
    let context = context(true, true, Vec::new());
    let ask = |operation: &str, signatures: u8| {
        let estimate = json!({ "operation": operation, "size": 30_042, "signatures": signatures });
        call(
            &context,
            "/network/fees",
            json!({ "estimates": [estimate] }),
        )
    };
    // Five signatures on one side and four on the other: the largest swap that fits.
    for signatures in [8, 9] {
        let fees = ask("SWAP", signatures).expect("answers");
        assert_eq!(fees["estimates"][0]["signatures"], signatures);
        assert!(fees["estimates"][0]["fee"].is_string());
    }
    for (operation, signatures) in [("SWAP", 10), ("TRANSFER", 8)] {
        let error = ask(operation, signatures).expect_err("refused");
        assert_eq!(error.details.get("refusal"), Some(&json!("bad_number")));
    }
}

#[test]
fn the_lock_routes() {
    let htlc = LockKind::Htlc {
        hash_lock: [9; 32],
        expiry_height: 5_000,
    };
    let time = LockKind::TimeLock { unlock_slot: 100 };
    let locks = vec![
        open_lock(0x31, htlc, 1, 2),
        open_lock(0x32, time, 1, 1),
        open_lock(0x33, LockKind::TimeLock { unlock_slot: 1 }, 4, 1),
    ];
    let context = context(true, true, locks);
    let one = call(&context, "/lock", json!({ "lock_id": "31".repeat(32) })).expect("answers");
    let lock = &one["lock"];
    assert_eq!(lock["kind"], "htlc");
    assert_eq!(lock["state"], "open");
    assert_eq!(lock["closed"], Value::Null);
    assert_eq!(lock["secret"], Value::Null);
    assert_eq!(lock["hash_lock"], "09".repeat(32));
    assert_eq!(lock["expiry_height"], 5_000);
    assert_eq!(lock["expiry_final"], false);
    assert_eq!(lock["safe_claim_until_height"], 5_000);
    assert_eq!(lock["currency"]["symbol"], "GLD");
    assert_eq!(lock["created"]["height"], 3);
    let timed = call(&context, "/lock", json!({ "lock_id": "32".repeat(32) })).expect("answers");
    assert_eq!(timed["lock"]["unlock_slot"], 100);
    assert_eq!(timed["lock"]["unlock_time"], 800);
    let missing =
        call(&context, "/lock", json!({ "lock_id": "99".repeat(32) })).expect_err("absent");
    assert_eq!(missing.code.entry().code, 2006);
    assert_eq!(missing.code.entry().status, 404);

    // The account of the first sender: two locks as a sender, one of them as a recipient too.
    let account = address(1).to_text(Hrp::Tice);
    let all = call(
        &context,
        "/account/locks",
        json!({ "account_identifier": { "address": account } }),
    )
    .expect("answers");
    assert_eq!(all["total_count"], 4);
    let only = call(
        &context,
        "/account/locks",
        json!({ "account_identifier": { "address": account }, "role": "recipient", "kind": "time-lock" }),
    )
    .expect("answers");
    assert_eq!(only["total_count"], 2);
    assert_eq!(only["locks"][0]["role"], "recipient");
    assert_eq!(only["locks"][0]["claimable_now"], false);
    assert_eq!(only["locks"][1]["claimable_now"], true);
    // The slot of the tip plus one is 1 (the tip is at time 0): a lock unlocking at slot 100 is not yet claimable.
    let bad = call(
        &context,
        "/account/locks",
        json!({ "account_identifier": { "address": account }, "state": "claimed" }),
    )
    .expect_err("refused");
    assert_eq!(refusal(&bad), (1000, Some("bad_flag".into())));
    let bad = call(
        &context,
        "/account/locks",
        json!({ "account_identifier": { "address": account }, "role": "both" }),
    )
    .expect_err("refused");
    assert_eq!(refusal(&bad), (1000, Some("bad_flag".into())));

    // The members of the details and of the balances.
    let details = call(
        &context,
        "/account/details",
        json!({ "account_identifier": { "address": account } }),
    )
    .expect("answers");
    assert_eq!(details["locks"]["sender_count"], 2);
    assert_eq!(details["locks"]["recipient_count"], 2);
    assert_eq!(details["locks"]["as_recipient"][0]["claimable_now"], false);
    assert_eq!(details["locks"]["as_recipient"][1]["claimable_now"], true);
    let balances = call(
        &context,
        "/account/all-balances",
        json!({ "account_identifier": { "address": account } }),
    )
    .expect("answers");
    let entries = balances["account_balances"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[1]["balance_type"], "locked_as_sender");
    assert_eq!(entries[1]["balances"][0]["value"], "200");
    assert_eq!(entries[2]["balance_type"], "locked_as_recipient");
    assert_eq!(entries[2]["balances"][0]["value"], "200");
    assert_eq!(entries[2]["metadata"]["claimable_now"][0]["value"], "100");
}

#[test]
fn a_requested_currency_is_judged_against_the_registry() {
    let context = context(true, true, Vec::new());
    let account = address(5).to_text(Hrp::Tice);
    let ask = |currencies: Value| {
        call(
            &context,
            "/account/balance",
            json!({ "account_identifier": { "address": account }, "currencies": currencies }),
        )
    };
    let gold = |symbol: &str, decimals: u64| json!({ "symbol": symbol, "decimals": decimals, "metadata": { "asset_id": "a9".repeat(32) } });
    let answer = ask(json!([gold("GLD", 2)])).expect("answers");
    assert_eq!(answer["balances"][0]["value"], "0");
    assert_eq!(answer["balances"][0]["currency"]["symbol"], "GLD");
    assert_eq!(
        ask(json!([gold("GLD", 3)]))
            .expect_err("mismatch")
            .code
            .entry()
            .code,
        1006
    );
    assert_eq!(
        ask(json!([gold("XYZ", 2)]))
            .expect_err("mismatch")
            .code
            .entry()
            .code,
        1006
    );
    let unknown =
        json!({ "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": "cc".repeat(32) } });
    assert_eq!(
        ask(json!([unknown]))
            .expect_err("unknown")
            .code
            .entry()
            .code,
        1005
    );
    // The details carry the balances where the layer is in force.
    let details = call(
        &context,
        "/account/details",
        json!({ "account_identifier": { "address": account } }),
    )
    .expect("answers");
    assert_eq!(details["balances"].as_array().unwrap().len(), 1);
}

#[test]
fn the_per_asset_members_do_not_exist_before_the_layer() {
    // Features on, but the state does not hold the layer yet (the activating block is not applied).
    let context = context(true, false, Vec::new());
    let list = call(&context, "/asset/list", json!({})).expect("answers");
    let root = list["assets"][0].as_object().unwrap();
    assert!(root.get("name").is_none());
    assert!(root.get("locked").is_none());
    let error = call(&context, "/asset/list", json!({ "symbol": "ROOT" })).expect_err("refused");
    assert_eq!(error.details.get("refusal"), Some(&json!("unknown_field")));
    // The balances member of the details is absent too.
    let details = call(
        &context,
        "/account/details",
        json!({ "account_identifier": { "address": address(5).to_text(Hrp::Tice) } }),
    )
    .expect("answers");
    assert!(details.get("balances").is_none());
}

/// All networks serve the same document, including conditional operations. Keep the
/// digest alongside the dispatcher checks so other schema changes are reviewed too.
#[test]
fn the_openapi_document_is_pinned() {
    let text = include_str!("../assets/api.json");
    let digest = heartwood_primitives::hash::sha256(text.as_bytes());
    assert_eq!(
        heartwood_primitives::hex::encode(&digest),
        "e3fd4640393dbe600e1f664c1c2004ba69db447abd47cea1f2259ad94e12d960"
    );
}

/// A state that knows every asset and every lock a transaction names: the rows of the operations are
/// then judged on the stored transactions of the signed vectors, whatever they name.
struct Anything;

impl StateView for Anything {
    fn account(&self, _address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        Box::pin(async { Ok(None) })
    }
    fn name(&self, _name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        Box::pin(async { Ok(None) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn supply(&self, _asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        Box::pin(async { Ok(None) })
    }
    fn voters(&self, _name: Name, _offset: usize, _limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        Box::pin(async { Ok(VoterPage::default()) })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        Box::pin(async { Ok(Arc::new(Ranking::default())) })
    }
    fn attestation(&self, _account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        Box::pin(async { Ok(None) })
    }
    fn asset_record(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetRecord>>> {
        let found = (!asset.is_root()).then(|| record(*asset.as_bytes(), "Any", "ANY", 1));
        Box::pin(async move { Ok(found) })
    }
    fn lock(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<LockRecord>>> {
        let mut lock = open_lock(0, LockKind::TimeLock { unlock_slot: 1 }, 6, 7);
        lock.id = id;
        Box::pin(async move { Ok(Some(lock)) })
    }
}

fn vector_records(directory: &str, class: &str) -> Vec<Value> {
    let path = format!(
        "{}/../../vectors/{directory}/{class}.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {error}"))
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] == "apply")
        .collect()
}

/// The operations and the per-asset totals of the stored signed transactions of every kind of the
/// asset group (`api.md` sections 4.6 and 5).
#[test]
fn the_operations_of_the_asset_group_follow_section_five() {
    use heartwood_crypto::assets::TimeLockBounds;
    use heartwood_crypto::managers::SeedbedFeatures;
    use heartwood_crypto::transactions::types::Operation;
    use heartwood_crypto::transactions::{Transaction, TxRules};

    use crate::facts::{Facts, totals_of};
    use crate::render::operations_with;

    let context = context_over(true, Arc::new(Anything));
    let rules = TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: heartwood_crypto::assets::fields::last_slot(8),
        }),
        ..TxRules::default()
    };
    let mut kinds = std::collections::BTreeSet::new();
    let mut overflowing = 0;
    for class in ["ac-rules", "ac-swap"] {
        for record in vector_records("ac-signed", class) {
            let Some(text) = record["output"]["tx_hex"].as_str() else {
                continue;
            };
            let bytes = heartwood_primitives::hex::decode(text).expect("hex");
            let Ok(transaction) = Transaction::<Operation>::decode(&bytes, &rules) else {
                continue;
            };
            let operation = &transaction.unsigned().operation;
            if operation.kind().feature().is_none() {
                continue;
            }
            let facts = block_on(Facts::gather(
                &context,
                std::slice::from_ref(&transaction),
                true,
            ))
            .expect("facts");
            let ops = operations_with(&transaction, Hrp::Tice, true, &facts).expect("operations");
            let fee = usize::from(transaction.unsigned().fee > 0);
            let id = record["id"].as_str().unwrap_or_default();
            // Indexes run from 0 without gaps.
            for (index, op) in ops.iter().enumerate() {
                assert_eq!(op["operation_identifier"]["index"], index, "{id}");
            }
            let body_ops = ops.len() - fee;
            // A total that does not fit 128 bits is a fault of the node; a stored refusal record
            // that adds amounts past the width is not a chain, and has no totals.
            let totals = totals_of([&transaction], &facts).ok();
            if totals.is_none() {
                overflowing += 1;
            }
            let totals = totals.unwrap_or_default();
            match operation {
                Operation::AssetCreate(create) => {
                    let credited: u128 = ops[fee..]
                        .iter()
                        .map(|op| {
                            op["amount"]["value"]
                                .as_str()
                                .unwrap()
                                .parse::<u128>()
                                .unwrap()
                        })
                        .sum();
                    assert_eq!(credited, create.supply(), "{id}");
                    let expected =
                        create.distribution().len() + usize::from(create.remainder() > 0);
                    assert_eq!(body_ops, expected, "{id}");
                    let total = totals.values().next().expect("one asset");
                    assert_eq!(
                        (total.issued, total.inflow),
                        (create.supply(), create.supply())
                    );
                }
                Operation::AssetExit(exit) => {
                    assert_eq!(body_ops, 1, "{id}");
                    assert_eq!(
                        ops[fee]["amount"]["value"],
                        format!("-{}", exit.amount()),
                        "{id}"
                    );
                    assert_eq!(totals.values().next().unwrap().exited, exit.amount());
                }
                Operation::TimeLockTransfer(lock) => {
                    assert_eq!(body_ops, lock.entries().len(), "{id}");
                    assert!(ops[fee]["metadata"]["lock_id"].is_string(), "{id}");
                }
                Operation::TimeLockClaim(claim) => assert_eq!(body_ops, claim.ids().len(), "{id}"),
                Operation::HtlcLock(_) | Operation::HtlcClaim(_) | Operation::HtlcRefund(_) => {
                    assert_eq!(body_ops, 1, "{id}");
                }
                Operation::Swap(_) => {
                    assert_eq!(body_ops, 4, "{id}");
                    assert_eq!(ops[fee + 1]["related_operations"][0]["index"], fee, "{id}");
                    assert_eq!(
                        ops[fee + 3]["related_operations"][0]["index"],
                        fee + 2,
                        "{id}"
                    );
                    assert_eq!(totals.len(), 2, "{id}");
                }
                _ => assert_eq!(body_ops, 1, "{id}"),
            }
            kinds.insert(operation.kind().name());
        }
    }
    assert_eq!(kinds.len(), 13, "{kinds:?}");
    assert!(
        overflowing < 10,
        "{overflowing} transactions without totals"
    );
}

#[test]
fn a_transaction_the_pool_dropped_is_not_found_with_the_code_it_was_dropped_with() {
    let dropped = [0xd1_u8; 32];
    let pool = || {
        Arc::new(DroppedPool {
            id: dropped,
            code: "unlock_not_in_future",
        })
    };
    let hash = |id: [u8; 32]| json!({ "transaction_identifier": { "hash": hex(&id) } });
    // Where the layer is in force: the code stands in the details of the not-found answer; a
    // transaction the log does not hold is not found without it.
    let context = context_pooled(
        true,
        Arc::new(World {
            layer: true,
            locks: Vec::new(),
        }),
        pool(),
    );
    let error = call(&context, "/mempool/transaction", hash(dropped)).expect_err("not found");
    assert_eq!(error.code.entry().code, 2001);
    assert_eq!(
        error.details.get("dropped"),
        Some(&json!("unlock_not_in_future"))
    );
    let error = call(&context, "/mempool/transaction", hash([0xd2; 32])).expect_err("not found");
    assert_eq!(error.code.entry().code, 2001);
    assert!(error.details.get("dropped").is_none());
    // Without the layer the log is not read: the answer is the one of before.
    let context = context_pooled(
        false,
        Arc::new(World {
            layer: false,
            locks: Vec::new(),
        }),
        pool(),
    );
    let error = call(&context, "/mempool/transaction", hash(dropped)).expect_err("not found");
    assert_eq!(error.code.entry().code, 2001);
    assert!(error.details.get("dropped").is_none());
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A state of `count` registered assets (and ROOT) that counts its record reads, with or without
/// the paged read of the asset list.
struct Registry {
    count: u8,
    paged: bool,
    record_reads: std::sync::atomic::AtomicUsize,
}

impl Registry {
    fn id(n: u8) -> AssetId {
        AssetId::from_bytes([n.max(1); 32])
    }
    fn creator(n: u8) -> Address {
        address(n % 3 + 1)
    }
    fn reads(&self) -> usize {
        self.record_reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StateView for Registry {
    fn account(&self, _address: Address) -> BoxFuture<'_, Read<Option<Account>>> {
        Box::pin(async { Ok(None) })
    }
    fn name(&self, _name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>> {
        Box::pin(async { Ok(None) })
    }
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>> {
        let mut all = vec![AssetId::ROOT];
        all.extend((1..=self.count).rev().map(Registry::id));
        Box::pin(async move { Ok(all) })
    }
    fn supply(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>> {
        let found = World {
            layer: true,
            locks: Vec::new(),
        }
        .counters(&AssetId::from_bytes(if asset.is_root() {
            [0; 32]
        } else {
            GOLD
        }));
        Box::pin(async move { Ok(found) })
    }
    fn voters(&self, _name: Name, _offset: usize, _limit: usize) -> BoxFuture<'_, Read<VoterPage>> {
        Box::pin(async { Ok(VoterPage::default()) })
    }
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>> {
        Box::pin(async { Ok(Arc::new(Ranking::default())) })
    }
    fn attestation(&self, _account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>> {
        Box::pin(async { Ok(None) })
    }
    fn asset_layer(&self) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async { Ok(true) })
    }
    fn asset_record(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetRecord>>> {
        self.record_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let found = (!asset.is_root()).then(|| record(*asset.as_bytes(), "Coin", "GLD", 0));
        Box::pin(async move { Ok(found) })
    }
    fn asset_created(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetCreated>>> {
        let n = asset.as_bytes()[0];
        let found = (!asset.is_root()).then(|| AssetCreated {
            transaction_id: [n; 32],
            height: 2,
            creator: Registry::creator(n),
        });
        Box::pin(async move { Ok(found) })
    }
    fn asset_page(&self, query: AssetQuery) -> BoxFuture<'_, Read<Option<AssetPage>>> {
        if !self.paged {
            return Box::pin(async { Ok(None) });
        }
        let mut all: Vec<AssetId> = Vec::new();
        if query.includes_root() {
            all.push(AssetId::ROOT);
        }
        for n in 1..=self.count {
            let creator_ok = query
                .creator
                .is_none_or(|wanted| wanted == Registry::creator(n));
            let symbol_ok = query.symbol.as_deref().is_none_or(|wanted| wanted == "GLD");
            if creator_ok && symbol_ok && !query.filters_authority() {
                all.push(Registry::id(n));
            }
        }
        all.sort();
        let total = all.len();
        let assets = all
            .into_iter()
            .skip(query.offset)
            .take(query.limit)
            .collect();
        Box::pin(async move { Ok(Some(AssetPage { assets, total })) })
    }
}

#[test]
fn the_asset_list_of_a_view_with_a_paged_read_costs_the_page_and_answers_the_same() {
    let build = |paged: bool| {
        let view = Arc::new(Registry {
            count: 120,
            paged,
            record_reads: std::sync::atomic::AtomicUsize::new(0),
        });
        (
            context_over(true, Arc::clone(&view) as Arc<dyn StateView>),
            view,
        )
    };
    let creator = Registry::creator(1).to_text(Hrp::Tice);
    let queries = [
        json!({}),
        json!({ "offset": 5, "limit": 3 }),
        json!({ "offset": 118, "limit": 10 }),
        json!({ "offset": 500, "limit": 10 }),
        json!({ "creator": creator, "limit": 4 }),
        json!({ "symbol": "GLD", "offset": 10, "limit": 2 }),
        json!({ "symbol": "SLV" }),
        json!({"holder":creator}),
        json!({"pending":creator}),
    ];
    for query in queries {
        let (scanned, plain) = build(false);
        let (paged, fast) = build(true);
        let slow = call(&scanned, "/asset/list", query.clone()).expect("answers");
        let quick = call(&paged, "/asset/list", query.clone()).expect("answers");
        assert_eq!(slow, quick, "{query}");
        // The page is read, not every asset: the reads of the records depend on the page only.
        let shown = quick["assets"].as_array().map_or(0, Vec::len);
        assert!(plain.reads() >= 120, "{query}: {}", plain.reads());
        assert!(
            fast.reads() <= 3 * shown + 1,
            "{query}: {} reads",
            fast.reads()
        );
    }
}

#[test]
fn the_locked_totals_of_an_account_read_each_lock_a_bounded_number_of_times() {
    let count: u32 = 5_000;
    let locks: Vec<LockRecord> = (0..count)
        .map(|n| {
            let mut lock = open_lock(0, LockKind::TimeLock { unlock_slot: 1 }, 6, 5);
            let mut id = [0_u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            lock.id = id;
            lock
        })
        .collect();
    let context = context(true, true, locks);
    let account = address(5).to_text(Hrp::Tice);
    LOCK_ROWS_READ.with(|total| total.set(0));
    let balances = call(
        &context,
        "/account/all-balances",
        json!({ "account_identifier": { "address": account } }),
    )
    .expect("answers");
    let entries = balances["account_balances"].as_array().unwrap();
    let payable = entries
        .iter()
        .find(|entry| entry["balance_type"] == "locked_as_recipient")
        .expect("a total as recipient");
    assert_eq!(payable["balances"][0]["value"], "500000");
    // Every lock is read about once, not once per page before it.
    let read = LOCK_ROWS_READ.with(std::cell::Cell::get);
    assert!(
        read <= 3 * count as usize,
        "{read} index rows read for {count} locks"
    );
}

/// A pool that changes between the moment a route starts and the moment its page is read: an
/// arrival, or a block that takes transactions, as on a relay with a forger.
struct MovingPool {
    held: std::sync::atomic::AtomicUsize,
    after: usize,
}

impl MovingPool {
    fn new(held: usize, after: usize) -> Arc<MovingPool> {
        Arc::new(MovingPool {
            held: std::sync::atomic::AtomicUsize::new(held),
            after,
        })
    }
}

impl PoolView for MovingPool {
    fn by_arrival(
        &self,
        offset: usize,
        limit: usize,
    ) -> BoxFuture<'_, Read<(Vec<[u8; 32]>, usize)>> {
        self.held
            .store(self.after, std::sync::atomic::Ordering::SeqCst);
        let ids = (0..self.after).map(|at| [at as u8; 32]);
        let page = ids.skip(offset).take(limit).collect();
        let total = self.held.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { Ok((page, total)) })
    }
    fn get(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>> {
        Box::pin(async { Ok(None) })
    }
    fn highest_nonce(&self, _sender: Address) -> BoxFuture<'_, Read<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }
}

impl Submitter for MovingPool {
    fn max_per_request(&self) -> usize {
        40
    }
    fn submit(&self, _client: ClientKey, _entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>> {
        Box::pin(async { Ok(BatchResult::default()) })
    }
    fn confirmed(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async { Ok(false) })
    }
}

/// `/mempool` answers its page and its `total_count` from one moment of the pool, also when the
/// pool changes while the answer is made (`docs/spec/api.md` section 4.8): never more ids than
/// the count allows, and never a `next_offset` that is the offset asked.
#[test]
fn the_mempool_page_and_its_count_come_from_one_moment() {
    // (held when the route starts, held when the page is read, offset, limit) and the answer:
    // (ids, total_count, next_offset).
    type Asked = (usize, usize, u64, u64);
    type Answered = (usize, usize, Option<u64>);
    let cases: [(Asked, Answered); 7] = [
        ((8, 9, 0, 100), (9, 9, None)),
        ((8, 12, 0, 100), (12, 12, None)),
        ((8, 9, 3, 3), (3, 9, Some(6))),
        ((8, 9, 6, 3), (3, 9, None)),
        ((40, 0, 0, 100), (0, 0, None)),
        ((40, 30, 0, 100), (30, 30, None)),
        ((40, 5, 10, 3), (0, 5, None)),
    ];
    for ((held, after, offset, limit), (ids, total, next)) in cases {
        let context = context_pooled(
            false,
            Arc::new(World {
                layer: false,
                locks: Vec::new(),
            }),
            MovingPool::new(held, after),
        );
        let body = json!({ "offset": offset, "limit": limit });
        let answer = call(&context, "/mempool", body).expect("an answer");
        let case = format!("{held} then {after}, offset {offset}, limit {limit}");
        assert_eq!(
            answer["transaction_identifiers"].as_array().map(Vec::len),
            Some(ids),
            "{case}"
        );
        assert_eq!(answer["total_count"], json!(total), "{case}");
        assert_eq!(
            answer.get("next_offset").cloned(),
            next.map(Value::from),
            "{case}"
        );
    }
}
