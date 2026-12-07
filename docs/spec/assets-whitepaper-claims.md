# Whitepaper claims about assets, swaps and locks, and where this specification states them

Each row is one claim that the whitepaper makes about native assets, atomic swaps, hash time-locked transfers,
time-locked transfers or Seedbed, with the clause of `assets.md` (or the file it refers to) that states it. A
claim is **matched** when a clause says the same thing; **matched with a detail** when the clause adds a
rule the whitepaper does not print; **follow-up** when the whitepaper's text has to change, or is silent, and
the change is listed at the end. The whitepaper is the authority for intent: no row lets this specification
override it, and a row marked follow-up asks for the whitepaper to be corrected or completed, not for the rule
to be ignored.

Section names are the whitepaper's.

## Accounts, transactions and native assets

| # | Section | Claim | Clause | Status |
|---|---|---|---|---|
| 1 | Operations | `ASSET_CREATE` creates a native asset with its fixed supply and credits each entry of an optional distribution list and the remainder to the creator | 4.1, 11 | matched with a detail: recipients strictly increasing (follow-up 14) |
| 2 | Operations | `ASSET_METADATA_UPDATE` replaces the metadata URI and content hash together | 4.2, 11 | matched |
| 3 | Operations | Authority propose, accept, cancel move the asset authority to a new holder | 4.3, 11 | matched |
| 4 | Operations | Authority renounce gives up the asset authority permanently | 4.3, 11 | matched |
| 5 | Operations | The atomic swap exchanges two assets between a maker who signed an offer and a taker who submits it and pays the fee, all or nothing, with no partial fills | 4.9, 6, 11 | matched |
| 6 | Operations | The hash time-locked transfer has lock, claim and refund | 4.6 to 4.8, 11 | matched |
| 7 | Operations | The time-locked transfer places units in one or more non-revocable entries, one per tranche, each claimable by its recipient only after its unlock time; the recipient claims | 4.4, 4.5, 9.3, 11 | matched with a detail: the units go to the entry's recipient, and anyone may submit the claim (the whitepaper's "Time-locked transfers" section says so; follow-up 11) |
| 8 | Operations | Type names of the swap, hash time-locked and time-locked operations are open | 2 | follow-up 1 |
| 9 | Operations | Every value operation names its AssetID (`asset_id`), and an atomic swap names two | 4 | matched with a detail: claims and refunds name the asset too, and `ASSET_CREATE` names none because the id is derived (5) |
| 10 | Transfers | A transfer names one AssetID and pays 1 to 256 recipients | 2 (body unchanged); `operations.md` | matched |
| 11 | Fees | Every transaction pays its fee in ROOT, whatever it moves | 8 | matched |
| 12 | Fees | The minimum fee is `(addonBytes[type] + ceil(size / 2)) × minFee` | 8 | follow-up 2 |
| 13 | Fees | Burning ROOT: zero fee, minimum 0.02 ROOT; burning any other asset: the ordinary size-based fee, no minimum | 2, 8 | matched with a detail: a `BURN` of another asset has no `addonBytes` key; its fee is the size term alone (section 8) |
| 14 | Fees | Every fee, surcharges included, is 90 % burned and the rest goes to the forging validator | 8 | matched |
| 15 | Fees | The asset surcharges and the fees of the swap, the locks and the time-locked operations are open; the exit and the distribution list have no surcharge | 8 | follow-up 3 |
| 16 | Limits | Recipients per transfer: 1 to 256 | 2 | matched |
| 17 | Limits | Transaction size and message size are open | 4.9 (sizes), `transactions.md` | follow-up 4 |
| 18 | Asset identity | An asset's identity is its 32-byte AssetID; names and tickers are metadata and need not be unique | 1, 3 | matched |
| 19 | Asset identity | A native AssetID is a SHA-256 over a domain tag, the chain (chain identifier and genesis hash), the creator's address and the creator nonce; no randomness, no registry | 5 | matched |
| 20 | Asset identity | No two creations produce the same id, because an account's nonce never repeats | 11 (the guard `asset_already_exists`), 15 | matched |
| 21 | Asset record | Name: 1 to 32 bytes of text without control characters; never changes | 3 | matched with a detail: invisible and default-ignorable characters are refused too (follow-up 5) |
| 22 | Asset record | Symbol: 1 to 12 characters from A to Z and 0 to 9; never changes | 3 | matched |
| 23 | Asset record | Decimals: 0 to 18, set at creation | 3 | matched |
| 24 | Asset record | Metadata URI: at most 256 bytes, beginning with `https://` or `ipfs://`; changes only together with the content hash, by the asset authority | 3, 4.2, 11 | matched with a detail: printable ASCII only, at least 8 bytes, longer than its prefix |
| 25 | Asset record | Content hash: 32 bytes, the SHA-256 of the hosted document; consensus only stores it | 3 | matched |
| 26 | Asset record | The asset record keeps the asset authority and the supply counters | 9.1 | matched |
| 27 | Asset record | There is no rename operation | 2 (no such operation) | matched |
| 28 | Asset record | Consensus neither reserves nor deduplicates symbols | 3 | matched |
| 29 | Supply and distribution | Every native asset has a fixed supply; `ASSET_CREATE` fixes it and credits it: each listed recipient its amount, the remainder to the creator | 4.1, 11 | matched |
| 30 | Supply and distribution | No operation creates further units of any asset: no minting, no cap to raise, no key that could dilute holders | 9.2, 11 | matched for native assets: the effects table has no operation that raises `issued` of a native asset. ROOT's block rewards are outside this layer and are not changed by it |
| 31 | Supply and distribution | A creation's list distributes at most 256 entries at creation; a longer distribution uses ordinary transfers of 1 to 256 recipients; a reserve can be released on a schedule of time-locked transfers | 4.1, 4.4, 11 | matched with a detail: recipients strictly increasing, which makes them distinct (follow-up 14) |
| 32 | Authorities | One role: the asset authority, which replaces the metadata URI and content hash | 9.1 | matched |
| 33 | Authorities | The creator chooses the holder of the role (single-key or multisig); it defaults to the creator | 9.1, 11 | follow-up 15: the body names no holder; the sender is the first holder, and the role moves by propose and accept |
| 34 | Authorities | The asset authority cannot debit, move or freeze any holder's units or create units | 11 (no operation of the role touches balances) | matched |
| 35 | Authorities | The role moves in two steps: propose and accept; until acceptance the holder can cancel; the role can be renounced permanently; renouncing it freezes the URI and hash | 11 | matched |
| 36 | Lifecycle | Consensus keeps no lifecycle state for an asset; descriptive labels are the explorer's, derived from counters and records | 9.1 (no state exists) | matched |
| 37 | Supply counters | Four counters per asset: issued, burned, migrated_out, hosted | 9.1, 9.2 | matched |
| 38 | Supply counters | For a native asset, issued is the whole supply created and never changes; a burn adds to burned and an exit to migrated_out | 9.2, 11 | matched |
| 39 | Supply counters | After every block each node checks, for every asset, balances plus open locks equals issued minus burned minus migrated_out | 9.2 | matched |
| 40 | Supply counters | The second sum covers open hash time-locked transfers and time-locked entries not yet claimed | 9.2 (escrow total) | matched |
| 41 | Supply counters | A node that finds a violation stops | 9.2, 15 (`conservation_violation`) | matched |
| 42 | Burn | Any holder can destroy their own units of any asset with `BURN(asset, amount)`; burned units count as burned, never as migrated out | 2, 11 | matched |
| 43 | Atomic swaps | The maker signs the offer off chain with ML-DSA-65 under the offer's own signing domain, with every signature its account requires | 5, 6 | matched |
| 44 | Atomic swaps | The offer names the maker, what it gives, what it wants, an expiry height and the maker's nonce | 4.9 | matched |
| 45 | Atomic swaps | Consensus accepts the swap only if the signatures are valid, the maker's nonce still equals the offer's, the block is below the expiry height, and both parties hold their amounts | 11 | matched |
| 46 | Atomic swaps | It moves both amounts in the same transaction, or nothing | 11 (effects, undo) | matched |
| 47 | Atomic swaps | An offer is filled whole or not at all | 4.9, 11 | matched |
| 48 | Atomic swaps | The swap advances the maker's nonce as well as the taker's, so an offer can never be replayed | 6, 11 | matched |
| 49 | Atomic swaps | Any other transaction by the maker cancels every open offer it has signed | 6, 13 | matched with a detail: the offer lapses when the maker's nonce changes, so any transaction that advances the maker's nonce cancels it, including a name claim that names the maker as holder, which raises the holder's nonce although the holder sent nothing (follow-up 16) |
| 50 | Atomic swaps | The chain keeps no offers and no order book; the taker pays the fee | 6, 8 | matched |
| 51 | Atomic swaps | Consensus runs no order book, no automated market maker, no liquidity pool | 2 (the operation list) | matched |
| 52 | Atomic swaps | (silent) A swap of an asset for itself, or by the maker itself | 3, 11 | follow-up 6 |
| 53 | Atomic swaps | (silent) A maker that has never sent a transaction has no key on record | 6, 11 | follow-up 7 |
| 54 | Hash time-locked transfers | Three fixed operations for any asset, no script | 2, 4.6 to 4.8 | matched |
| 55 | Hash time-locked transfers | Lock: names asset, amount, recipient, hash lock, expiry height; the amount leaves the sender's balance | 4.6, 11 | matched |
| 56 | Hash time-locked transfers | The hash lock is the plain SHA-256 of a 32-byte secret, with no domain tag | 1, 5 | matched |
| 57 | Hash time-locked transfers | Consensus rejects a lock whose expiry is less than 900 blocks above the block's height | 7, 11 | matched on the public networks (900); a development network may use a smaller value, a pending exception to the whitepaper (follow-up 8); the public networks are named by the network profile of section 7 rule 5, keyed by the chain ids of `README.md` |
| 58 | Hash time-locked transfers | Claim: until the expiry height is final, anyone may claim by revealing a secret that hashes to the lock; the amount goes to the named recipient; the submitter pays the fee | 10, 11 | matched |
| 59 | Hash time-locked transfers | Refund: once the expiry height is final, only the sender can refund; from then on no claim is valid | 11 | matched |
| 60 | Hash time-locked transfers | Each lock ends exactly once, by a claim or a refund | 9.3, 11 | matched |
| 61 | Hash time-locked transfers | No step relies on classical cryptography | 5 (SHA-256 lock, ML-DSA-65 signatures) | matched |
| 62 | Hash time-locked transfers | A claim counts once its block is final | 11 (the safe deadline) | matched |
| 63 | Hash time-locked transfers | A claim in a block that is reverted can be submitted again, since the secret is already public | 11 (the safe deadline) | follow-up 9: true only while the expiry is not final on the winning branch |
| 64 | Hash time-locked transfers | Expiry is judged against finality, so a stall never shortens the claim window; claims and refunds stay admissible while user transactions are paused | 2, 10, 11, 13 | matched on a network that enforces finality (`docs/finality.md` sections 6 and 13); the value a hash-lock rule reads on a development network that does not enforce finality is still open (section 10, follow-up 18) |
| 65 | Hash time-locked transfers | The API exposes the secret a claim reveals | 16 | matched |
| 66 | Hash time-locked transfers | No lock, claim or refund creates or destroys units or changes a supply counter | 9.2, 11 | matched |
| 67 | Hash time-locked transfers | The ordering of the two locks of a cross-chain swap is the wallets' | (outside consensus) | matched: not a rule of this specification |
| 68 | Time-locked transfers | Units of one asset in one or more entries, each claimable only after its own unlock time; any sender, any asset, ROOT included | 4.4, 11 | matched |
| 69 | Time-locked transfers | An unlock time is a slot time: the slot number × 8 s, counted from genesis | 3 | follow-up 10 |
| 70 | Time-locked transfers | Nothing unlocks automatically; after the unlock time anyone may submit the claim; the units go to the entry's recipient; the submitter pays | 4.5, 11 | matched |
| 71 | Time-locked transfers | No one can revoke an entry, the sender included | 9.3 | matched |
| 72 | Time-locked transfers | Locked units sit in escrow, not in any balance; they carry no vote weight; the supply check counts them | 9.2, 9.3, 12 | matched |
| 73 | Time-locked transfers | Creating or claiming an entry changes no supply counter | 9.2, 11 | matched |
| 74 | Time-locked transfers | Each entry pays a surcharge and must hold a minimum amount; the values are open | 7, 8, 11 | follow-up 3 |
| 75 | Seedbed | A Seedbed asset uses the same operations as every native asset | 2 | matched |
| 76 | Seedbed | Distribution by transfers of 1 to 256 recipients and by time-locked transfers for vesting and reserves | 4.4, 11 | matched |

## Economics, Consensus, Integrations and Security model

| # | Section | Claim | Clause | Status |
|---|---|---|---|---|
| 77 | Economics (Team allocation) | 18,000,000 ROOT of the team pool are placed in 16 entries of 1,125,000 ROOT payable to the team account, in one or more time-locked transfers, in the first blocks after genesis | 4.4, 8 (the cost of 16 tranches) | matched: no asset operation is allowed in the genesis block itself (`genesis.md`) |
| 78 | Consensus (Validators and voting) | ROOT held in a hash time-locked transfer or a time-locked entry carries no vote weight | 9.3, 12 | matched |
| 79 | Consensus (Validators and voting) | The vote threshold counts ROOT's supply with the units in locks still counted | 12 | matched |
| 80 | Consensus (When finality stalls) | While paused, blocks carry only evidence, validator system messages and the claims and refunds of hash time-locked transfers | 2, 11, 13 | matched: the list of `docs/finality.md` section 13 is evidence, validator registration, resignation and revoke, the validator key update, and the claims and refunds of hash time-locked transfers; of the asset layer only `HTLC_CLAIM` and `HTLC_REFUND` are admitted, and a time-locked claim is refused |
| 81 | Post-quantum cryptography (Hashing) | The hash lock of a hash time-locked transfer is untagged | 1, 5 | matched |
| 82 | Post-quantum cryptography (Signing domains) | The offer has its own signing domain | 5 | matched |
| 83 | Node API | `/assets/{id}` returns an asset's on-chain fields, supply counters and authority; the asset's exits are listed with their memos | 16 | matched with a detail: the node's own routes are `/asset/list`, `/asset` and `/asset/exits` in the style of `api.md` (every call a `POST` of a JSON object that names the network), not `/assets/{id}`, and a memo is returned as text and as hex; the content of the answers is that of section 16, and the route names are provisional with `api.md` (follow-up 17) |
| 84 | Node API | Balances can be filtered by asset; no `assetId` means ROOT | 16 | matched |
| 85 | Node API | Block totals are computed per asset from the block's transactions | 16 | matched |
| 86 | Node API | "Received" means exactly "this transaction credits this address", per a published table | 16 (the received table) | matched |
| 87 | Verified-asset lists | A ticker proves nothing; the AssetID identifies an asset; consensus has no rule about look-alike symbols | 3 | matched |
| 88 | Trading and swaps | An offer lapses when its maker's nonce changes | 6 | matched |
| 89 | Trading and swaps | Wallets treat a claim as complete only once its block is final | 11 (the safe deadline), 16 | matched (a wallet rule) |
| 90 | Security model (Assurance) | The campaign covers replayed and cancelled swap offers, claims and refunds around the expiry height, claim races near finality, claims of time-locked entries around their unlock times, attempts to revoke them, and no classical cryptography on the IceRoot side | the rules of 11 and the candidate vectors | matched: the vectors have a record for each; the campaign itself is a test activity |

## Migration (exit and distribution list), added with the amended whitepaper

| # | Section | Claim | Clause | Status |
|---|---|---|---|---|
| 91 | Operations | `ASSET_EXIT` burns an amount of one of the sender's own assets other than ROOT, with a memo; the units count as migrated out | 2, 4.10, 11 | matched |
| 92 | Migration | An exit destroys the holder's units and counts them as migrated out, never as burned | 9.2, 11 | matched |
| 93 | Migration | The chain stores the memo with the transaction and never reads it; the node API returns each exit with its memo | 4.10, 16 | matched |
| 94 | Migration | The chain guarantees that the units are destroyed and counted and the memo is kept; what happens on the destination depends on that chain | 4.10 (what the chain guarantees and what it does not) | matched |
| 95 | Migration | `ASSET_EXIT` names an asset and an amount of at least 1; there is no refund, so an exit never creates units | 3, 4.10, 11 | matched |
| 96 | Migration | ROOT never exits: a transaction that names ROOT in an exit is refused, in blocks and in the pool; ROOT's migrated_out stays zero | 11, 13 | matched |
| 97 | Migration | The exit has no destination allow-list, no activation delay, no out flag and no migration authority | 4.10, 11 | matched |
| 98 | Migration | An exit is not admitted during the user-transaction pause of a finality stall | 2, 13 | matched |
| 99 | Migration | The memo is the transaction's ordinary memo: at most 255 bytes of UTF-8 text, paid for by size; the chain never reads it, and there is nothing beyond 255 bytes | 3, 4.10 | matched |
| 100 | Migration | A creation may add a distribution list of at most 256 entries, each an address and an amount; the remainder goes to the creator, who may also appear in the list; each amount at least 1; the sum at most the supply | 3, 4.1, 11 | matched with a detail: recipients are strictly increasing in byte order, which makes them distinct (follow-up 14) |
| 101 | Migration | Nothing is minted, then or later, and the list adds no per-entry fee; its bytes pay the size-based fee | 4.1, 8, 9.2 | matched |
| 102 | Migration | A created token works with every other asset operation, including hash time-locked transfers | 2, 11 | matched |
| 103 | Migration | Burned units and migrated-out units are always counted separately | 9.1, 9.2 | matched |
| 104 | Migration | Exit tools and a reference verifier may exist; they never run on validators and never touch consensus | 4.10 | matched: nothing of them is part of this specification |

## Follow-ups for the whitepaper

1. Give the type names of the swap, hash time-locked and time-locked operations (section 2 lists them).
2. The fee formula needs the allowance and the fee units: the size term subtracts `witnessAllowance` per
   signature, and the surcharge is multiplied by the number of units (one per entry of a time-locked
   transfer). The same applies to the economics section's repetition of the formula.
3. Fill the open fee values from section 8 once the values for the final networks are fixed: the asset
   surcharges, the swap, lock, claim and refund fees, and the time-locked transfer's surcharge, minimum amount
   and maximum entries per transaction (256 in this release).
4. Fill the transaction and message size limits (the transaction limit is 32,768 bytes; a swap between two
   five-signature parties does not fit).
5. State that an asset name also refuses invisible and default-ignorable characters, not only control
   characters.
6. Add to the conditions under which consensus accepts a swap: the two assets differ, and the maker is not the
   taker.
7. A maker that has never sent a transaction has no key on record; the sentence that no transaction other than the
   first and a key rotation carries a key needs the exception that a swap carries its maker's key when the maker
   has none on record.
8. State that the 900-block minimum is the value of the public networks, and that development networks may use a
   smaller minimum so that a lock's whole life fits a short test run.
9. The sentence "a claim in a block that is reverted can be submitted again" holds only while the expiry is not
   final on the winning branch; add the recipient's safe deadline (a claim included at or below the expiry
   height is final no later than the expiry).
10. State from which instant an unlock slot is counted: from the network's epoch (the timestamp base of block
    headers), not from the genesis block's own time.
11. The Operations table says that "the recipient claims" a time-locked entry, and the Time-locked transfers section
    says that anyone may submit the claim and the units go to the recipient. Say it once: anyone may submit, the
    recipient is credited.
12. The Fees section prints the formula without the allowance and the fee units; until follow-up 2 is made, the
    interim rule is the one of section 8 of the specification, which the candidate vectors use.
13. The Transactions section says that adding or replacing signatures never changes a transaction's id. For a swap the
    maker's signed offer is part of the body and so of the id; replacing the maker's signature changes the swap
    transaction's id (the taker's own signatures are still outside it). Qualify the sentence: signatures in the witness
    never change the id, and a signed object that an operation carries in its body (a swap offer, a name-transfer
    authorization, a proof of possession, double-signing evidence) is part of the body.
14. The Migration section says that the recipients of a distribution list are distinct. The specification requires them
    strictly increasing as 32-byte strings (one encoding per body, a single-pass check); a repeat is therefore refused as
    well. Say "in ascending order" there.
15. The Authorities section says that the creator chooses the holder of the role. The creation body has no holder field:
    the first holder is the sender (a single-key, two-key or multisig account), and a later holder is chosen by propose
    and accept. Say that the creator is the first holder and hands the role over by propose and accept.
16. The Atomic swaps section says that any other transaction by the maker cancels every open offer it has signed. The
    offer lapses when the maker's nonce changes, and a name claim that names the maker as holder raises the maker's
    nonce without the maker sending a transaction. Say "any transaction that advances the maker's nonce".
17. The Node API section names the route `/assets/{id}`. The node's own API reads like the Mesh API and is not
    compatible with it; its routes for assets are `/asset/list` and `/asset` (`api.md`, section 4.19) and, with the asset
    release, `/asset/exits`, and the exit's memo is returned as text and as hex. Use the names of the API specification.
18. The Hash time-locked transfers section judges expiry against finality. A network that does not enforce finality (a
    development network may run without it) has no finalized height that protects anything; say that the claim and
    refund rule holds as written on a network that enforces finality, and give the rule of the other networks once it
    is decided (`assets.md` section 10).
