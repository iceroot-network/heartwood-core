-- Schema version 4 of a node's store, the IceRoot schema (version 1 plus `round_keys`; version 3 adds the tails of
-- the validator and key-index records of a chain that enforces finality, which are bytes of their `record` BLOBs, and
-- holds the tables of a later part of the finality release at the end of this file). Ids, keys, hashes and addresses are
-- 32-byte BLOBs, amounts are 16-byte big-endian BLOBs (a u128 does not fit an INTEGER), heights,
-- counts and times are INTEGERs. State records are the byte strings of heartwood-state's record
-- format, stored whole beside the columns an index needs. Every table is STRICT.

-- The chain's identity: schema_version, chain_id, genesis_id and state_format.
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE blocks (
    height                       INTEGER PRIMARY KEY,
    id                           BLOB    NOT NULL UNIQUE CHECK (length(id) = 32),
    version                      INTEGER NOT NULL,
    timestamp                    INTEGER NOT NULL UNIQUE,
    previous_block               BLOB    NOT NULL CHECK (length(previous_block) = 32),
    number_of_transactions       INTEGER NOT NULL,
    total_fee                    BLOB    NOT NULL CHECK (length(total_fee) = 16),
    reward                       BLOB    NOT NULL CHECK (length(reward) = 16),
    payload_length               INTEGER NOT NULL,
    payload_root                 BLOB    NOT NULL CHECK (length(payload_root) = 32),
    witness_root                 BLOB    NOT NULL CHECK (length(witness_root) = 32),
    economics_hash               BLOB    NOT NULL CHECK (length(economics_hash) = 32),
    producer                     BLOB    NOT NULL CHECK (length(producer) = 32),
    max_height_previously_forged INTEGER NOT NULL,
    max_height_prevoted          INTEGER NOT NULL,
    validator_set_hash           BLOB    NOT NULL CHECK (length(validator_set_hash) = 32),
    witness                      BLOB    NOT NULL
) STRICT;
CREATE INDEX blocks_producer ON blocks (producer);

CREATE TABLE transactions (
    id           BLOB    PRIMARY KEY CHECK (length(id) = 32),
    block_height INTEGER NOT NULL REFERENCES blocks (height) ON DELETE CASCADE,
    sequence     INTEGER NOT NULL,
    sender       BLOB    NOT NULL CHECK (length(sender) = 32),
    type_group   INTEGER NOT NULL,
    type_id      INTEGER NOT NULL,
    fee          BLOB    NOT NULL CHECK (length(fee) = 16),
    bytes        BLOB    NOT NULL,
    UNIQUE (block_height, sequence)
) STRICT;
CREATE INDEX transactions_sender ON transactions (sender);

-- One record per account (the versioned account record, balances included) and, beside it, the
-- balances an ordered index needs.
CREATE TABLE accounts (
    address BLOB PRIMARY KEY CHECK (length(address) = 32),
    record  BLOB NOT NULL
) STRICT;

CREATE TABLE balances (
    address  BLOB NOT NULL CHECK (length(address) = 32),
    asset_id BLOB NOT NULL CHECK (length(asset_id) = 32),
    amount   BLOB NOT NULL CHECK (length(amount) = 16),
    PRIMARY KEY (address, asset_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX balances_asset_amount ON balances (asset_id, amount DESC);

CREATE TABLE names (
    name   BLOB PRIMARY KEY,
    holder BLOB NOT NULL CHECK (length(holder) = 32),
    record BLOB NOT NULL
) STRICT;
CREATE INDEX names_holder ON names (holder);

CREATE TABLE validators (
    account BLOB PRIMARY KEY CHECK (length(account) = 32),
    record  BLOB NOT NULL
) STRICT;

-- Key id to the set of (role, holder) memberships.
CREATE TABLE key_index (
    key_id BLOB PRIMARY KEY CHECK (length(key_id) = 32),
    record BLOB NOT NULL
) STRICT;

-- The supply counters (one record) and the round state (one record).
CREATE TABLE supply (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    record BLOB    NOT NULL
) STRICT;

CREATE TABLE round_state (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    round  INTEGER NOT NULL,
    record BLOB    NOT NULL
) STRICT;

-- The tip, the missed slots and the digest of the state at the tip (one record).
CREATE TABLE chain_state (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    height   INTEGER NOT NULL,
    block_id BLOB    NOT NULL CHECK (length(block_id) = 32),
    record   BLOB    NOT NULL
) STRICT;

-- The seated validators of each round, in forging order.
CREATE TABLE rounds (
    round         INTEGER NOT NULL,
    position      INTEGER NOT NULL,
    validator     BLOB    NOT NULL CHECK (length(validator) = 32),
    PRIMARY KEY (round, position)
) STRICT, WITHOUT ROWID;

-- The consensus key of each seat of a round, by the seat's position in the forging order (the
-- position of `rounds`): the key table of a round counted by slot. A round has either no row here
-- or one row per seat of its `rounds` list.
CREATE TABLE round_keys (
    round    INTEGER NOT NULL,
    position INTEGER NOT NULL,
    key_id   BLOB    NOT NULL CHECK (length(key_id) = 32),
    PRIMARY KEY (round, position)
) STRICT, WITHOUT ROWID;

CREATE TABLE missed_blocks (
    timestamp INTEGER PRIMARY KEY,
    height    INTEGER NOT NULL,
    validator BLOB    NOT NULL CHECK (length(validator) = 32)
) STRICT;
CREATE INDEX missed_blocks_height ON missed_blocks (height);

-- What reverting each block above the genesis block needs.
CREATE TABLE undo (
    height INTEGER PRIMARY KEY REFERENCES blocks (height) ON DELETE CASCADE,
    record BLOB    NOT NULL
) STRICT;

-- The digest of every milestone entry the tip has reached.
CREATE TABLE milestone_entries (
    height INTEGER PRIMARY KEY,
    digest BLOB    NOT NULL CHECK (length(digest) = 32)
) STRICT;

-- Node-local: the software version each validator's node last announced, and the round it did.
CREATE TABLE validator_versions (
    validator BLOB    PRIMARY KEY CHECK (length(validator) = 32),
    round     INTEGER NOT NULL,
    version   TEXT    NOT NULL
) STRICT;

-- Version 3: the tables a later part of the finality release keeps are added below, in this version.

-- The recovery records this chain decided: one row per record, written with the block whose round start decided it.
CREATE TABLE recovery_decisions (
    round       INTEGER PRIMARY KEY CHECK (round BETWEEN 2 AND 4294967295),
    set_id      INTEGER NOT NULL    CHECK (set_id BETWEEN 1 AND 4294967295),
    record_hash BLOB    NOT NULL    CHECK (length(record_hash) = 32),
    outcome     INTEGER NOT NULL    CHECK (outcome IN (1, 2)),
    height      INTEGER NOT NULL    REFERENCES blocks (height) ON DELETE CASCADE
) STRICT;
CREATE INDEX recovery_decisions_height ON recovery_decisions (height);

-- Node-local: each set change that took effect, keyed by the round of its effect, with the height of the block that
-- recorded its election, the two accounts, the entrant's consensus key in the effect round's key table and the set
-- sequence from that round. Written with the block whose round start applied the change; removed when the round record
-- names an earlier round (a revert or a rollback); cleared with the state and written again by the replay from the
-- genesis block. Never pruned, and no digest covers it: the builder of finality proofs reads it.
CREATE TABLE finality_changes (
    effect_round    INTEGER PRIMARY KEY CHECK (effect_round BETWEEN 2 AND 4294967295),
    election_height INTEGER NOT NULL    CHECK (election_height BETWEEN 2 AND 4294967295),
    leaving         BLOB    NOT NULL    CHECK (length(leaving) = 32),
    entering        BLOB    NOT NULL    CHECK (length(entering) = 32),
    entrant_key_id  BLOB    NOT NULL    CHECK (length(entrant_key_id) = 32),
    sequence        INTEGER NOT NULL    CHECK (sequence BETWEEN 0 AND 4294967295)
) STRICT;

-- @@ version 4 @@
-- Version 4: the asset release. A file of version 3 is stepped to it when it is opened: everything below this
-- line is the step, and it only adds tables.

-- One record per registered native asset (heartwood-state's record, stored whole). ROOT has no row here.
CREATE TABLE asset_records (
    asset_id BLOB PRIMARY KEY CHECK (length(asset_id) = 32),
    record   BLOB NOT NULL
) STRICT;

-- The layers' marker (one record: from which block the asset layer exists, and the escrow), written by the block that
-- runs the migration that creates a layer.
CREATE TABLE asset_layer (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    record BLOB    NOT NULL
) STRICT;

-- Derived, not consensus: who created an asset and where. A reverted block takes its rows with it.
CREATE TABLE asset_index (
    asset_id       BLOB    PRIMARY KEY CHECK (length(asset_id) = 32),
    transaction_id BLOB    NOT NULL UNIQUE CHECK (length(transaction_id) = 32),
    height         INTEGER NOT NULL REFERENCES blocks (height) ON DELETE CASCADE,
    creator        BLOB    NOT NULL CHECK (length(creator) = 32),
    symbol         BLOB    NOT NULL
) STRICT;
CREATE INDEX asset_index_creator ON asset_index (creator, asset_id);
CREATE INDEX asset_index_symbol ON asset_index (symbol, asset_id);
CREATE INDEX asset_index_height ON asset_index (height);

-- Derived, not consensus: the exits of an asset in block order.
CREATE TABLE asset_exits (
    transaction_id BLOB    PRIMARY KEY CHECK (length(transaction_id) = 32),
    height         INTEGER NOT NULL REFERENCES blocks (height) ON DELETE CASCADE,
    sequence       INTEGER NOT NULL,
    asset_id       BLOB    NOT NULL CHECK (length(asset_id) = 32),
    sender         BLOB    NOT NULL CHECK (length(sender) = 32),
    amount         BLOB    NOT NULL CHECK (length(amount) = 16),
    memo           BLOB    NOT NULL,
    UNIQUE (height, sequence)
) STRICT;
CREATE INDEX asset_exits_asset ON asset_exits (asset_id, height, sequence);

-- One record per open escrow entry (heartwood-state's record, stored whole): a time-locked or hash time-locked
-- entry that has not been claimed or refunded.
CREATE TABLE escrow_entries (
    escrow_id BLOB PRIMARY KEY CHECK (length(escrow_id) = 32),
    record    BLOB NOT NULL
) STRICT;

-- Derived, not consensus: every escrow entry opened, with the side that closed it. kind is 1 for a time lock and 2 for
-- a hash lock; state is 0 open, 1 claimed, 2 refunded. A reverted block takes the rows it opened with it (the
-- cascade) and puts back the rows it closed (delete_blocks_above), so closed_height has no foreign key.
CREATE TABLE escrow_index (
    escrow_id          BLOB    PRIMARY KEY CHECK (length(escrow_id) = 32),
    kind               INTEGER NOT NULL CHECK (kind IN (1, 2)),
    asset_id           BLOB    NOT NULL CHECK (length(asset_id) = 32),
    sender             BLOB    NOT NULL CHECK (length(sender) = 32),
    recipient          BLOB    NOT NULL CHECK (length(recipient) = 32),
    amount             BLOB    NOT NULL CHECK (length(amount) = 16),
    opened_height      INTEGER NOT NULL REFERENCES blocks (height) ON DELETE CASCADE,
    opened_transaction BLOB    NOT NULL CHECK (length(opened_transaction) = 32),
    state              INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
    closed_height      INTEGER,
    closed_transaction BLOB    CHECK (closed_transaction IS NULL OR length(closed_transaction) = 32),
    secret             BLOB    CHECK (secret IS NULL OR length(secret) = 32),
    CHECK ((state = 0) = (closed_height IS NULL))
) STRICT;
CREATE INDEX escrow_index_sender ON escrow_index (sender, state, opened_height);
CREATE INDEX escrow_index_recipient ON escrow_index (recipient, state, opened_height);
CREATE INDEX escrow_index_asset ON escrow_index (asset_id, state, opened_height);
CREATE INDEX escrow_index_opened ON escrow_index (opened_height);
CREATE INDEX escrow_index_closed ON escrow_index (closed_height);
