//! The indexer's own SQLite schema.
//!
//! Every table that holds what a block derived has the block's `height` in its key, so taking a
//! block back is one `DELETE ... WHERE height > ?` per table and nothing else: no row of a taken
//! back block stays, whatever the table. The two event logs are the exception by design: they are
//! append-only, and a revert adds to them.
//!
//! Amounts are 16-byte big-endian blobs (a `u128`), counters that may pass 2^63 are 8-byte
//! big-endian blobs, ids, addresses and asset ids are 32-byte blobs, heights and times are
//! integers. A later stage adds a new schema version; a file of another version is refused (one
//! of an older version with the way out, `writer::way_out`).

/// The schema version, kept in the file's `user_version`. Version 7 is the mark of a version-6
/// index with sealed history (`sealing::VERSION` was 7), so a plain index goes from 6 to 8. The
/// number lives in the database crate (`sealing::INDEX_VERSION`), beside the stopped upgrade that
/// reads it.
pub const SCHEMA_VERSION: u32 = heartwood_blockchain::sealing::INDEX_VERSION;

/// The schema of version 8.
pub const SCHEMA: &str = "
-- The indexer's facts that are not blocks: the chain it is bound to, what it last saw of its relay,
-- and why it halted. Keys: chain_id, genesis_hash, ceremony_id, relay_tip, relay_synced,
-- halt_code, halt_height, halt_id, mismatch, stream_epoch (8 random bytes, set when the file is
-- created or, for a file without one, when it is next opened: the event stream's epoch),
-- finalized_sent (on a network that enforces finality, the highest height a block.finalized event
-- named; never lowered, also by a revert).
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE blocks (
    height          INTEGER PRIMARY KEY,
    id              BLOB NOT NULL UNIQUE,
    previous        BLOB NOT NULL,
    timestamp       INTEGER NOT NULL,
    version         INTEGER NOT NULL,
    producer        BLOB NOT NULL,
    round           INTEGER NOT NULL,
    transactions    INTEGER NOT NULL,
    payload_length  INTEGER NOT NULL,
    size            INTEGER NOT NULL,
    total_fee       BLOB NOT NULL,
    reward          BLOB NOT NULL,
    burned_fees     BLOB NOT NULL,
    forger_payout   BLOB NOT NULL,
    payload_root    BLOB NOT NULL,
    witness_root    BLOB NOT NULL,
    economics_hash  BLOB NOT NULL
);
CREATE INDEX blocks_by_producer ON blocks (producer, height);
CREATE INDEX blocks_by_time ON blocks (timestamp);

-- A slot with no block, with the validator scheduled for it, by the height of the block after it.
CREATE TABLE missed_slots (
    height     INTEGER NOT NULL,
    ordinal    INTEGER NOT NULL,
    start_time INTEGER NOT NULL,
    validator  BLOB NOT NULL,
    PRIMARY KEY (height, ordinal)
) WITHOUT ROWID;
CREATE INDEX missed_by_validator ON missed_slots (validator, start_time);

CREATE TABLE transactions (
    height      INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    id          BLOB NOT NULL,
    type_group  INTEGER NOT NULL,
    type_id     INTEGER NOT NULL,
    type_name   TEXT NOT NULL,
    sender      BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    fee         BLOB NOT NULL,
    memo        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    bytes       BLOB NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX transactions_by_id ON transactions (id);
CREATE INDEX transactions_by_sender ON transactions (sender, height, position);
CREATE INDEX transactions_by_memo ON transactions (memo, height, position);

-- The operations of api.md section 5, the block-level ones at position = the block's transaction
-- count. A balance operation has an asset, a magnitude and a sign (1 credit, -1 debit); the others
-- have none of the three.
CREATE TABLE operations (
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    idx      INTEGER NOT NULL,
    type     TEXT NOT NULL,
    address  BLOB NOT NULL,
    asset    BLOB,
    amount   BLOB,
    sign     INTEGER,
    related  INTEGER,
    PRIMARY KEY (height, position, idx)
) WITHOUT ROWID;
CREATE INDEX operations_by_address ON operations (address, height, position, idx);
CREATE INDEX operations_by_type ON operations (type, height, position, idx);

-- The received table of indexer.md section 3, in table order (ordinal) inside a block.
CREATE TABLE received (
    height  INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    idx     INTEGER NOT NULL,
    kind    TEXT NOT NULL,
    address BLOB NOT NULL,
    sender  BLOB,
    asset   BLOB NOT NULL,
    amount  BLOB NOT NULL,
    PRIMARY KEY (height, ordinal)
) WITHOUT ROWID;
CREATE INDEX received_by_address ON received (address, height, ordinal);
-- The payments of an address (the measurements read the transfers one account sent), and whether one
-- account ever sent another a transfer.
CREATE INDEX received_by_sender ON received (sender, height, ordinal);
CREATE INDEX received_by_pair ON received (sender, address, height);

-- The balance of an account in an asset after the block at height, for the blocks that changed
-- it: the balance at any height is the newest row at or below it.
CREATE TABLE balances (
    address BLOB NOT NULL,
    asset   BLOB NOT NULL,
    height  INTEGER NOT NULL,
    balance BLOB NOT NULL,
    PRIMARY KEY (address, asset, height)
) WITHOUT ROWID;
CREATE INDEX balances_by_height ON balances (height);
-- The holders of an asset (indexer.md 2.20): the accounts that have a row for it.
CREATE INDEX balances_by_asset ON balances (asset, height, address);

CREATE TABLE votes (
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    voter    BLOB NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX votes_by_voter ON votes (voter, height, position);

CREATE TABLE vote_entries (
    height       INTEGER NOT NULL,
    position     INTEGER NOT NULL,
    idx          INTEGER NOT NULL,
    validator    TEXT NOT NULL,
    basis_points INTEGER NOT NULL,
    PRIMARY KEY (height, position, idx)
) WITHOUT ROWID;
CREATE INDEX vote_entries_by_validator ON vote_entries (validator, height, position);

-- The validator accounts and their names, by the block that registered them.
CREATE TABLE validator_registrations (
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    address  BLOB NOT NULL,
    name     TEXT NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX registrations_by_address ON validator_registrations (address);
CREATE INDEX registrations_by_name ON validator_registrations (name);

-- Every SHARE_DECLARE, with the block's time.
CREATE TABLE share_terms (
    height         INTEGER NOT NULL,
    position       INTEGER NOT NULL,
    validator      BLOB NOT NULL,
    timestamp      INTEGER NOT NULL,
    share_bp       INTEGER NOT NULL,
    interval_days  INTEGER NOT NULL,
    payout         BLOB NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX share_terms_by_validator ON share_terms (validator, height, position);

-- The key events of indexer.md 2.8, in chronological order per account: a nonce-1 transaction's
-- carried key, a rotation of either key, a second key, a conversion to multisig. `key_id` and
-- `public_key` are the new key's (none for a multisig), `members` is the multisig's members as
-- repeated key id (32 bytes), key length (2 bytes, big-endian) and key.
CREATE TABLE key_events (
    height      INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    ordinal     INTEGER NOT NULL,
    account     BLOB NOT NULL,
    event       TEXT NOT NULL,
    key_id      BLOB,
    public_key  BLOB,
    threshold   INTEGER,
    members     BLOB,
    PRIMARY KEY (height, position, ordinal)
) WITHOUT ROWID;
CREATE INDEX key_events_by_account ON key_events (account, height, position, ordinal);

-- The nonces a transaction raised for an account that did not send it: a swap's maker and a name
-- claim's holder. `nonce` is the account's nonce after the transaction (8 bytes, big-endian).
CREATE TABLE account_nonces (
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    account  BLOB NOT NULL,
    nonce    BLOB NOT NULL,
    PRIMARY KEY (height, position, account)
) WITHOUT ROWID;
CREATE INDEX account_nonces_by_account ON account_nonces (account, height, position);

-- The ranking of each round's snapshot (indexer.md 2.9). `height` is the snapshot block: the last
-- block of the previous round (1 for round 1). One row per validator that was active at it.
CREATE TABLE round_snapshots (
    height      INTEGER NOT NULL,
    round       INTEGER NOT NULL,
    validator   BLOB NOT NULL,
    rank        INTEGER NOT NULL,
    seated      INTEGER NOT NULL,
    vote_weight BLOB NOT NULL,
    voters      INTEGER NOT NULL,
    -- The part of the weight that comes from voters the validator's account funded directly with a
    -- transfer in a block up to the snapshot block, and their number (indexer.md section 7).
    self_funded  BLOB NOT NULL,
    funded_voters INTEGER NOT NULL,
    -- The id of the consensus key the validator's seat holds for the round, from the state's key
    -- table at the opening block; only under rounds by slot, and only for a seated validator
    -- (NULL otherwise).
    consensus_key BLOB,
    PRIMARY KEY (height, round, validator)
) WITHOUT ROWID;
CREATE INDEX round_snapshots_by_validator ON round_snapshots (validator, round);

-- The rounds whose snapshot the index holds, including a round with no active registrations.
CREATE TABLE snapshot_rounds (
    height INTEGER NOT NULL,
    round  INTEGER PRIMARY KEY
);
CREATE INDEX snapshot_rounds_by_height ON snapshot_rounds (height);

-- What each voter contributed to a validator's weight at a snapshot (indexer.md section 6.4), for the
-- validators that have declared reward-sharing terms, as changes: a row says that from the snapshot
-- block `height` on the voter's weight toward the validator is `weight`, and a weight of 0 says
-- that the voter carries none any more. The weight at a snapshot is the newest row at or below its
-- block. `height` is the snapshot block, as in round_snapshots.
CREATE TABLE snapshot_voters (
    height    INTEGER NOT NULL,
    validator BLOB NOT NULL,
    voter     BLOB NOT NULL,
    weight    BLOB NOT NULL,
    PRIMARY KEY (height, validator, voter)
) WITHOUT ROWID;
CREATE INDEX snapshot_voters_by_voter ON snapshot_voters (validator, voter, height, weight);

-- Status after a transaction (position >= 0) or automatic resignation (position < 0,
-- ordered by account with the last inactive round in the low 32 bits).
-- 0 active, 1 temporarily resigned, 2 permanently resigned. Registration starts active.
CREATE TABLE validator_status (
    height    INTEGER NOT NULL,
    position  INTEGER NOT NULL,
    validator BLOB NOT NULL,
    status    INTEGER NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX validator_status_by_validator ON validator_status (validator, height, position);

-- The finality of a network that enforces it (indexer.md 2.17, 2.18; nothing on any other network):
-- the indexer's own tally's finalized height after each block.
CREATE TABLE finality_heights (
    height    INTEGER PRIMARY KEY,
    finalized INTEGER NOT NULL
);

-- Each round a block opened (`height`): the set sequence after the round start, whether the round
-- start ran the election check, and the change it recorded (the three NULL when none; the
-- election height of a recorded change is the opening block).
CREATE TABLE finality_rounds (
    height          INTEGER NOT NULL,
    round           INTEGER PRIMARY KEY,
    sequence        INTEGER NOT NULL,
    checked         INTEGER NOT NULL,
    election_height INTEGER,
    leaving         BLOB,
    entering        BLOB
);
CREATE INDEX finality_rounds_by_height ON finality_rounds (height);

-- The seated validators of each round a block opened, in seated-rank order (`seat` from 1), with
-- the place and the weight of each in the ranking of every registered validator at the round's
-- start.
CREATE TABLE finality_seats (
    height       INTEGER NOT NULL,
    round        INTEGER NOT NULL,
    seat         INTEGER NOT NULL,
    validator    BLOB NOT NULL,
    ranking_rank INTEGER NOT NULL,
    vote_weight  BLOB NOT NULL,
    PRIMARY KEY (round, seat)
) WITHOUT ROWID;
CREATE INDEX finality_seats_by_height ON finality_seats (height);

-- Each recorded evidence (`height`, `position` in the block) against `validator`, with its kind and
-- the bounds of its penalty: the jail from the recording block's round to `jail_end_round`, the
-- withholding to `withheld_until_round`.
CREATE TABLE penalties (
    height               INTEGER NOT NULL,
    position             INTEGER NOT NULL,
    validator            BLOB NOT NULL,
    tx_id                BLOB NOT NULL,
    kind                 TEXT NOT NULL,
    jail_start_round     INTEGER NOT NULL,
    jail_end_round       INTEGER NOT NULL,
    withheld_until_round INTEGER NOT NULL,
    PRIMARY KEY (height, position)
) WITHOUT ROWID;
CREATE INDEX penalties_by_validator ON penalties (validator, height, position);

-- The native assets the index has seen, written from the body of each ASSET_CREATE (indexer.md
-- section 3): `asset` is the id the creation derives, `position` the creating transaction's place
-- in the block `height`.
CREATE TABLE native_assets (
    asset    BLOB NOT NULL PRIMARY KEY,
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    tx_id    BLOB NOT NULL,
    creator  BLOB NOT NULL,
    symbol   TEXT NOT NULL,
    decimals INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX native_assets_by_height ON native_assets (height, position);

-- The transactions that name an asset in their body or move it (indexer.md 2.19), by the asset.
CREATE TABLE asset_transactions (
    asset    BLOB NOT NULL,
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (asset, height, position)
) WITHOUT ROWID;
CREATE INDEX asset_transactions_by_height ON asset_transactions (height);

-- The locks the index has seen opened (indexer.md 2.21): `id` is the escrow id, `kind` 0 for a time
-- lock (`unlock_slot`) and 1 for a hash lock (`hash_lock`, `expiry_height`). `height` and `position`
-- are the opening transaction's place.
CREATE TABLE locks (
    id            BLOB NOT NULL PRIMARY KEY,
    height        INTEGER NOT NULL,
    position      INTEGER NOT NULL,
    tx_id         BLOB NOT NULL,
    kind          INTEGER NOT NULL,
    asset         BLOB NOT NULL,
    amount        BLOB NOT NULL,
    sender        BLOB NOT NULL,
    recipient     BLOB NOT NULL,
    unlock_slot   INTEGER,
    hash_lock     BLOB,
    expiry_height INTEGER
) WITHOUT ROWID;
CREATE INDEX locks_by_height ON locks (height, position, id);
CREATE INDEX locks_by_sender ON locks (sender, height);
CREATE INDEX locks_by_recipient ON locks (recipient, height);
CREATE INDEX locks_by_asset ON locks (asset, height);

-- The lock a claim or a refund closed: `state` 1 claimed, 2 refunded, `secret` the one a claim of a
-- hash lock revealed. `height` and `position` are the closing transaction's place.
CREATE TABLE lock_closures (
    id       BLOB NOT NULL PRIMARY KEY,
    height   INTEGER NOT NULL,
    position INTEGER NOT NULL,
    tx_id    BLOB NOT NULL,
    state    INTEGER NOT NULL,
    secret   BLOB
) WITHOUT ROWID;
CREATE INDEX lock_closures_by_height ON lock_closures (height);

-- The swaps the index has seen executed (indexer.md 2.22), by offer id: an offer id is used at most
-- once on a chain.
CREATE TABLE swaps (
    offer_id    BLOB NOT NULL PRIMARY KEY,
    height      INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    tx_id       BLOB NOT NULL,
    maker       BLOB NOT NULL,
    taker       BLOB NOT NULL,
    give_asset  BLOB NOT NULL,
    give_amount BLOB NOT NULL,
    want_asset  BLOB NOT NULL,
    want_amount BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX swaps_by_height ON swaps (height, position);
CREATE INDEX swaps_by_maker ON swaps (maker, height);
CREATE INDEX swaps_by_taker ON swaps (taker, height);

-- The block event log of indexer.md 2.2: sequence from 0, no gaps, never rewritten.
CREATE TABLE block_events (
    sequence INTEGER PRIMARY KEY,
    kind     TEXT NOT NULL,
    height   INTEGER NOT NULL,
    id       BLOB NOT NULL
);

-- The event stream of indexer.md section 4: id from 1, no gaps, never rewritten. A block event
-- has no transaction columns.
CREATE TABLE stream_events (
    id        INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    height    INTEGER NOT NULL,
    block_id  BLOB NOT NULL,
    timestamp INTEGER NOT NULL,
    count     INTEGER,
    tx_id     BLOB,
    position  INTEGER,
    type_name TEXT,
    sender    BLOB
);
";

/// The table of the current holders of each asset, added to a file of [`SCHEMA_VERSION`] (or of
/// its sealed version) when the writer opens it: no schema version of its own, since it is
/// derived, it is rebuilt from `balances` whenever it does not match the indexed tip, and an
/// indexer that does not know it ignores it.
///
/// A row is an account whose balance of the asset at the indexed tip is above zero, with the
/// height of the `balances` row it copies. Amounts are 16-byte big-endian blobs, so the order of
/// the blobs is the numeric order and the index serves `ORDER BY balance DESC, address`. The table
/// is not in [`DERIVED`]: a revert does not delete it by height but puts back the rows of the
/// accounts the taken back blocks changed.
pub const HOLDERS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS asset_holders (
    asset   BLOB NOT NULL,
    address BLOB NOT NULL,
    height  INTEGER NOT NULL,
    balance BLOB NOT NULL,
    PRIMARY KEY (asset, address)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS asset_holders_by_balance ON asset_holders (asset, balance DESC, address);
";

/// The `meta` key that says which block `asset_holders` is exact for: the height (4 bytes, big
/// endian) and the id (32 bytes) of the indexed tip. It is saved in the commit of each block and
/// of each revert, so it names the tip the table matches; a file whose tip is another one has a
/// stale table, which is rebuilt when the writer opens the file and is not read.
pub const HOLDERS_TIP_KEY: &str = "holders_tip";

/// The tables that hold what a block derived: each has a `height` column, and a revert to height
/// `h` deletes the rows above `h` from each of them.
pub const DERIVED: [&str; 25] = [
    "blocks",
    "missed_slots",
    "transactions",
    "operations",
    "received",
    "balances",
    "votes",
    "vote_entries",
    "validator_registrations",
    "share_terms",
    "key_events",
    "account_nonces",
    "round_snapshots",
    "snapshot_rounds",
    "snapshot_voters",
    "validator_status",
    "finality_heights",
    "finality_rounds",
    "finality_seats",
    "penalties",
    "native_assets",
    "asset_transactions",
    "locks",
    "lock_closures",
    "swaps",
];
