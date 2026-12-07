# The asset view: what a wallet or an explorer shows, and where each fact comes from

This is the reference for applications that show IceRoot assets, locks and swaps: wallets, the explorer, the portal
and services built on the node API. It does not specify a user interface. It says which facts exist, which source
is authoritative for each, what must be labelled and what must be warned about. The rules of the facts themselves
are in `docs/spec/assets.md`; the formats of the two off-chain documents are in `docs/spec/asset-metadata.md` and
`docs/spec/verified-assets.md`.

Status: draft. Routes and field names follow `docs/spec/assets.md`, section 16; they enter the node API specification
(`docs/spec/api.md`) with the asset release and may change there.

## Three kinds of fact

Every statement an application makes about an asset is one of three kinds, and the application must not blur them
(see the whitepaper's Design principles, "Trust is stated, never blurred").

| Kind | Source | How to label it |
|---|---|---|
| **Ledger facts** | the node API, from the chain's state | shown plainly; they are what the chain says |
| **Issuer claims** | the hosted metadata document, after the hash check | shown under "details" or "show more", labelled "provided by the issuer" |
| **List statements** | a verified-asset list the user trusts | shown as a badge, with the name of the list on request |

An application never shows an issuer claim as a ledger fact, and never shows a list statement as the issuer's.

## Ledger facts

The node's own API reads like the Mesh API and is not compatible with it. The names in the Where column are the content
each fact comes from, written in the style of the node API specification. `/asset/list`, `/asset`, `/account/balance`,
`/account/all-balances`, `/network/fees` and `/finality/status` are routes of `api.md` today; **PROVISIONAL
(release-entry)**: the members this layer adds to their answers, and the routes `/asset/exits`, `/lock` and
`/account/locks`, enter `api.md` with the asset release.

| Fact | Where | Note |
|---|---|---|
| AssetID | `/asset`, the asset id | always shown next to the symbol, because the symbol proves nothing |
| Name, symbol, decimals | the same, the currency (`symbol`, `decimals`) and the name | they never change; show amounts with the asset's own decimals |
| Supply policy | `supply_policy` | `fixed` for a native asset: show "fixed supply". ROOT's value is `protocol`: show that its supply follows the block reward rules, never "fixed supply" |
| Supply counters | `counters`: `issued`, `burned`, `migrated_out`, `hosted`, and `locked` | `locked` is the amount in open locks; `hosted` is held on IceRoot, locked units included; `burned` and `migrated_out` are shown apart: destroyed on IceRoot, or left for another chain |
| Authority | `authorities.asset` | `{ holder, pending }`, `"renounced"` or `"protocol"`; there is one role and no lifecycle state |
| Exits | `/asset/exits`, and the transaction view of an `ASSET_EXIT` | see Exits |
| Creation | `created`: transaction id, height, creator | from the node's store; do not infer it from the asset record |
| Balance | `/account/balance` and `/account/all-balances` | a request without a currency means ROOT |
| Locked and claimable amounts | `as_recipient[]`, `as_sender[]` of `/account/details` and `/account/all-balances`; `/account/locks` lists the entries | see Locks |
| Fees | the fee estimate route | shows the exact floor, the surcharge included, before signing |
| Finality | `finalized` on blocks and transactions, and `/finality/status` | the signal to act on; see Finality |

## Issuer claims

Fetch the document at `metadata.uri`, compute the SHA-256 of the bytes, and compare it with `metadata.content_hash`.
If it differs, show no claim and say that the hosted document does not match the chain. If it matches, read it with
the rules of `asset-metadata.md` and show the website, description, logo, contact and links as claims of the issuer.
A matching hash means that the bytes are the ones the chain commits to. It does not mean that the claims are true or
that any list approves the asset, and the word "verified" is never used for it. A document that breaks a rule is shown
as unreadable with its refusal code.

If an asset has no metadata, show ledger facts only. Show the logo only after checking its own `sha256`. Show
a member the application does not know as an issuer claim at most, and never as a ledger fact.

## Verified badges and unknown assets

- A badge is shown only for an AssetID that a trusted list names. A list entry with a different name or symbol than
  the chain's still shows the badge, with the difference as a warning.
- An asset that no trusted list names, and that the user has not added or recognized, is **unknown**. Anyone can send
  any asset to any address, so unknown assets are collapsed behind a warning by default. An asset that the user adds
  on purpose is shown as the user's own addition: never with a badge, and never hidden by the "hide unknown assets"
  switch. The application offers a "hide unknown assets" switch, and a burn option
  for an asset the user does not want (`BURN` is available for any asset the user holds).
- Two assets with the same name and symbol are two assets. Show both AssetIDs when the user could confuse them.
- Names are not normalised by consensus: `e` followed by U+0301 and the single code point U+00E9 are two different
  names, and a name made only of look-alike or format characters that the rules allow can still look like another
  one. Show the AssetID beside every name, and warn when a name is not in Unicode Normalization Form C or differs from
  another known asset's name only by case, composition or script.

## Locks

**Time-locked entries** (vesting). Show each entry with its calendar date: the epoch of the network plus the unlock
slot times 8 seconds. Mark an entry claimable when its unlock slot is at or before the current slot
(`claimable_now`). A claim button is available to anyone, because anyone may submit the claim; the units go to the
entry's recipient and the submitter pays the fee. An entry payable to its own sender (every tranche of the team
lock is one) appears in `as_recipient` and in `as_sender`; a page that totals them counts it once, as
locked while open and as unlocked once claimed. A lock moves units out of the sender's balance, so a lock lowers the
balance shown and, for ROOT, the vote weight.

**Hash time-locked transfers.** Show the lock with its expiry height, whether the expiry is final (`expiry_final`),
the hash lock, the sender and the recipient, and the state (`open`, `claimed`, `refunded`). Show the secret that a
claim revealed once the lock is `claimed`; the other party of a cross-chain swap uses it on the other chain. Show the
recipient's safe deadline (`safe_claim_until_height`, equal to the expiry height): a claim included at or below it is
final no later than the expiry itself on any chain that keeps its block. If its block is lost to another branch, the
claim is not final there, and the recipient has to submit it again on the winning branch while the expiry is not yet
final on that branch; after that the sender may refund. When the next block's height is above it, warn the recipient before it
claims: the claim is valid while the expiry is not final, but its block can still be lost to a branch on which the
sender refunds. A claim counts as done only when its block is final.

**Genesis distribution page.** The explorer's figures per pool (locked, unlocked, distributed) come from the
account lock summaries, and every payout shows the program memo it carries.

## Authorities

Show the holder of the asset authority, any pending proposal and whether the role is renounced. Before a renounce,
warn: a renounce is permanent, and renouncing the asset authority freezes the metadata URI and hash. Before a proposal,
show the proposed account's full address, since the proposal is accepted only by that account. The authority has no
power over balances, over exits or over any route: no application shows a control for them.

## Exits

An exit is a burn of an asset other than ROOT that leaves IceRoot for another chain, with a memo. Show, for each exit
of an asset, the amount, the AssetID and the memo as the opaque blob it is: as text, with its hex beside it, labelled as
not checked by the chain. Show the totals `burned` and `migrated_out` apart. Before the user signs an exit, warn: the
chain does not check the memo or the destination, a memo that names no destination or a wrong one loses the units for
good, the exit cannot be undone and nothing on IceRoot refunds it. An application that offers exits asks for the
destination in the form the other chain's tools define, shows it back in full before signing, and does not offer an
empty memo without a second confirmation. ROOT shows no exit action at all, and the node refuses it. An exit is not
accepted while user transactions are paused (see Finality), and it counts as done when its block is final.

## Creation

A creation shows the name, symbol, decimals and supply, the metadata pointer, and, when the creator adds a distribution
list, the list: each recipient's full address and amount, the creator's remainder (supply minus the sum, possibly zero)
and a note that the list is part of the transaction, adds no per-entry fee, mints nothing and ends at 256 entries.
A builder sorts the entries by address; the node refuses a list that is not in that order, repeats a recipient, holds
a zero amount or adds up to more than the supply.

## Swaps

An offer is a signed file that anyone who holds it can take until it lapses. The review screen shows both sides with
their AssetIDs and amounts, the maker, the expiry height, the maker's nonce and the fee the taker pays. Say that the
offer lapses at once when its maker sends any transaction. For a swap with another chain, use hash time-locked
transfers: the first lock, made by the party that chose the secret, must expire after the second, with enough margin for the
other party to read the revealed secret on one chain and to have its own claim final on the other (a gap of one block
is not a margin). Prefer IceRoot as the first lock. Make IceRoot's lock the second one only after the user has chosen,
and seen, how many rounds of finality stall they accept on top of the margin, and not while finality is stalled
(`/finality/status`: a finalized height that does not advance; the stall rule of `docs/finality.md` section 13 alerts
after 4 rounds without new finality and pauses user transactions after 24): expiry is judged against finality, so a
stall that starts after the lock is made lengthens the claim window without bound. **PROVISIONAL (stall-report)**: the
node API has no member that says "stalled" or "paused"; until it has, an application reads the finalized height and
its age. Wait
for `finalized: true` before treating a claim as done.

## Finality

Act on `finalized: true`, not on a count of confirmations. A claim, a refund, a swap and a creation are shown as
pending until their block is final; a wallet that credits an asset to a user on a pending block says so. The member
`finalized` exists on a network that enforces finality (the public test network and mainnet); `/finality/status` gives
the finalized height in both modes, and its `mode` says whether finality is enforced. On a network that does not
enforce finality (a development network) no block is final in that sense and nothing is protected: say so, and do
not offer hash time-locked swaps there as if their expiry were protected.

## Refusals

When the node refuses a transaction it answers with a stable code. An application maps the code to its own words
and shows the code in the details. The codes of the asset layer are listed in `docs/spec/assets.md`, section 15.
The ones a user can act on:

| Code | Suggested meaning |
|---|---|
| `fee_too_low` | the fee is below the minimum for this transaction; use the fee estimate |
| `insufficient_balance` | not enough of the asset, or not enough ROOT for the fee |
| `unlock_not_in_future` | an unlock time is not after the block's time; choose a later date |
| `entry_below_minimum` | an entry is below one whole unit of the asset |
| `htlc_expiry_too_soon` | the lock's expiry is too close; use a longer lock |
| `htlc_secret_mismatch` | the secret does not match the lock |
| `htlc_expired` | the expiry is final; the sender may refund |
| `htlc_not_expired` | the expiry is not final yet; wait |
| `offer_nonce_mismatch` | the offer lapsed: its maker sent another transaction or it was taken |
| `offer_expired` | the offer's expiry height has passed |
| `maker_insufficient_balance` | the maker no longer holds what the offer gives |
| `metadata_unchanged` | the new URI and content hash are the same pair as the current ones |
| `not_authority_holder` | this account does not hold the role |
| `root_cannot_exit` | ROOT never leaves IceRoot; there is no exit action for it |
| `invalid_exit_amount` | an exit needs an amount of at least 1 |
| `invalid_distribution` | the creation list is out of order, repeats a recipient or holds an amount of zero |
| `distribution_exceeds_supply` | the amounts of the creation list add up to more than the supply |
| `paused` | user transactions are paused while finality is stalled; of the asset operations only hash-lock claims and refunds are accepted (a vesting claim has to wait) |
