# Round 3 independent implementation notes

All 921 apply records, 15 replay records and 67 setups agree against the amended text (branch ac0, tip a30e5cc1).
There are eight entries below. No unresolved vector difference remains.
No expected result, balance, fee, id or digest is embedded in the code.

## 1. Genesis refusals

The initial run had these 14 differences. Every record says
`genesis_type_refused` (the name of that round; the refusal is now `genesis_type_not_allowed`) and leaves the state unchanged.

| Record | Previous code result |
|---|---|
| `ac-rules:338` | accepted |
| `ac-rules:353` | accepted |
| `ac-rules:368` | accepted |
| `ac-rules:383` | accepted |
| `ac-rules:398` | accepted |
| `ac-rules:413` | accepted |
| `ac-rules:428` | accepted |
| `ac-rules:443` | `time_lock_not_unlocked` |
| `ac-rules:458` | accepted |
| `ac-rules:473` | accepted |
| `ac-rules:488` | accepted |
| `ac-rules:503` | accepted |
| `ac-rules:517` | accepted |
| `ac-rules:529` | accepted |

Sections 2 and 11 support every record. Section 2 places the refusal
immediately after the active type is known, before later fields are read.
The revised decoder takes the block height and refuses at that point.
The apply handler also guards height 1 for callers with decoded objects.
All 14 records now agree, including their unchanged digests and balances.

The printed position of step 0a after the common checks in section 11
could suggest a later check. Its reference to section 2 resolves this:
the explicit instruction before any later field takes precedence.
No silent rule is needed. An inactive type still returned `unknown_type` in that round (section 2 gives the present rule for an inactive and an unknown pair).

## 2. Refused ids and diagnostic lists

Round 2 treated refused-byte ids and list order as inferred conventions.
The revised vector README now specifies both. A refused transaction has
no id. Lists of changed ids are sorted in ascending order.

For example, `ac-rules:19` refuses an inactive type. The previous checker
could manufacture a diagnostic id from a witness suffix. That function
has been removed. The checker now checks that refusals have no id.
For `ac-rules:159` the implementation processes entries in wire order;
the checker sorts reported ids for comparison, preserving multiplicity.
Both readings follow the explicit answer conventions. Neither is now
ambiguous or silent. No observed round 3 difference came from these fields.

## 3. Account creation and hosted supply

Section 1 explicitly requires a new account on every credit, with nonce 0,
no key and a ROOT pair at zero. The existing shared credit method already
implements this for transfers, claims, refunds and both swap parties.
The ROOT pair is retained at zero. Other zero balance pairs are removed.
These are explicit rules now, not inferred rules.

Section 9.2 explicitly includes escrow in hosted supply for every asset.
The existing invariant sums liquid balances plus escrow and checks that
against hosted. Opening and closing escrow change no supply counter.
All setup and transaction digests agree. No conflicting record was found.

## 4. Common checks and fixture conventions

Section 11 makes the common checks normative before operation checks.
The existing implementation already follows that order after decoding
and the pause filter. The taker's signatures precede swap checks.
No change or inference was needed for those rules.

The revised README supplies the defaults previously inferred in round 2:
initial height 0, producer `forger`, reward 0, feature and fee parameters,
setup account authentication and the model digest layout. Its combined
digest has only the listed model sections. It is not the full chain digest.
The implementation retains that distinction.

Block context reward now takes precedence over the implementation's
fallback reward parameter. This follows the README's explicit block
reward field. All supplied setups and replays agree. There is no remaining
ambiguity about these fixture defaults or the parameter aliases it lists.

## 5. Remaining implementation conventions

The code converts ROOT surcharges to byte units using the configured base
rate. Section 8 requires exact conversion and section 7 distinguishes a
file loader from a parameter generator. The code assumes exact quotients
for generated default surcharges. Every supplied override meets that
assumption. It does not implement milestone loading or validate files.

The optional `addon_bytes` mapping uses the implementation's operation
names as keys. This internal alias is not specified by the text. The
fallback reward parameter is also an internal convenience. These are
representation choices, not additional consensus rules. Recomputing
default surcharges for fixture rate overrides is a generator convention;
it must not be read as changing inherited milestone file values.

No further rule inference was required in this round. Synthetic keys and
signatures follow the supplied fixture definitions, not real signature
verification.

## 6. Scope and validation

Every requested apply and replay record now supplies transaction bytes.
None is skipped. All 39 setups are processed from their supplied bytes.
The three `offer.file` records and 37 `offer.file_parse` records
remain excluded from the transaction checks. Reading A checks them.

`python3 -B indep/check_b.py` exits 0. The final counts are:
apply 761 agree, 0 differ, 0 skipped; replay 10 agree, 0 differ, 0 skipped;
setup 39 agree, 0 differ, 0 skipped.

## 7. Maker nonce exhaustion

Section 11 swap step 4 requires equality and a nonce below 2^64 - 1.
Reading B now checks both before the key and balance checks. Both failures
return offer_nonce_mismatch. Previously an equal maximum nonce executed,
then overflowed while encoding the digest. The revised records are right.
All 761 applies, 10 replays and 39 setups agree. None is skipped.

## 8. Order of the pause filter and the witness (amended text)

Against the amended section 11, one record was red: `ac-rules:789`
(a `paused` block, a transfer of ROOT from a sender with no key and nonce 2).
The previous code applied the pause filter before the witness, so it
answered `paused`; the record answers `bad_nonce`.

Supporting sentences. Section 11 step 1: "an account that has no key sends
only nonce 1: any other nonce is `bad_nonce` ... and this is the first
check of stage 2, whatever the operation." Step 2: the pause filter is
"first in stage 3". The closing paragraph of the consequences adds: "a
transaction whose witness fails is refused at stage 2 whether or not the
block is paused". Stage 2 (witness: nonce of a keyless sender, members,
signatures) therefore precedes the pause filter, which precedes the
operation's own checks. The code now authenticates first and filters
second. The genesis check (step 0) stays at decode, before both. The swap
paragraph agrees: "The taker's witness (stage 2) comes first, then the
pause filter." No difference remains; this was a reading error, not a
finding about the text.
