# Round 5 comparison notes (amended section 7, branch ac0 tip a30e5cc1)

`python3 -B check_a.py` passes against vectors/ac: 2,188 agreements (457
ac-fields, 1,250 ac-bodies, 223 ac-ids, 206 ac-fees, 52 offer-file records of
ac-swap), zero differences, zero skipped. Eleven ac-fields milestone records
were red before this round; entry 7 below says why. The older text of this
file (round 4) follows, with its counts.

Round 4: `python3 -B indep/check_a.py` passed: 1,789 agreements, zero differences
and zero skipped records. This covers every record of ac-fields, ac-bodies,
ac-ids and ac-fees, plus the offer.file and offer.file_parse records of
ac-swap. There are no remaining difference kinds to adjudicate. The five
numbered entries below document the text decisions and inferred rules.
The implementation does not read expected outputs.

## 1. Minimum lock bounds and milestone types

Section 7 rule 5 now explicitly rejects htlc.minLockBlocks above 2^32 - 1
with bad_value. The implementation adds that bound. The three previous
mismatches, ac-fields:284 through ac-fields:286, were implementation errors;
the records follow the text. Values below the network minimum retain
min_lock_blocks_too_low. Rule 6 assigns bad_value to wrong types, including
booleans, before range checks. The earlier round's type disagreements are
absent from this round's records.

The adapter accepts flattened set objects and validates this asset layer;
validation of unrelated configuration keys is outside its interface. This
is an inferred adapter boundary. Effective inheritance, required key
presence, dependencies and the three validation passes follow section 7.
Reading "becomes true" as a transition means naming true again does not
repeat activation. Zero add-ons count as present.

The parameter view uses false for absent flags, zero for absent add-ons and
256 for an absent entry limit. These are inferred display conventions,
never loader defaults. Without a round schedule, selecting entries by
height approximates activation at a round start. The transaction decoder
has no height input, so it cannot apply the genesis-only refusal there.

## 2. Offer file codes and integer widths

Section 6 preserves bad_amount_text for a readable amount string with bad
syntax, and amount_overflow for a decimal amount above the u128 maximum.
A numeric amount, a missing field, a wrong type or malformed hexadecimal
is offer_file_malformed. Zero is syntactically valid and reaches amount_zero
after witness framing and the same-asset check. Address and witness errors
retain their own codes. Section 15 includes these shared codes explicitly.

The version range is inferred from its one-byte field in section 4.9:
0 through 255 are representable. A representable version other than 1 is
invalid_offer_version; an integer outside that range is
 offer_file_malformed. The implementation now checks that range first.
Expiry height and maker nonce similarly use their four-byte and eight-byte
unsigned ranges. Booleans are wrong types. The order of field checks,
offer rules and the final optional offerId comparison follows section 6.
Extra keys are ignored as specified.

Offer writing returns the object, sorted compact JSON and computed ID;
parsing returns the offer and a round-trip comparison. These wrapper keys
are inferred from the adapter interface, rather than protocol fields.

## 3. Identifier adapter conventions

The offer mutation operation hashes the supplied fixed-width unsigned
fields without requiring an executable offer. This inferred distinction
allows a version mutation to test the ID definition over 141 bytes in
section 5. Ordinary offer encoders still validate field rules. The
transaction mutation operation hashes each supplied unsigned byte string.
Neither operation substitutes an expected hash or implicit fixture.

## 4. Fee, field and body adapter conventions

The fee.tx interface has no asset ID, so it uses the ordinary non-ROOT burn
fee. This is an inferred interface convention. The public transaction fee
helper accepts the asset ID and applies the specified zero ROOT burn floor.
The entry minimum adapter multiplies the supplied whole units by ten to
the supplied decimals. The unlock-time adapter uses the supplied block
time; the protocol block time is 8 seconds. Amount and fee results use
decimal strings. Body results use the adapter's field names. A successful
body decode checks exact re-encoding internally and returns only the body.
These result formats are inferred interface conventions.

## 5. Local helper boundaries and constants

For direct object encoding outside fixed-width integer ranges, the local
integer helper returns amount_overflow. A raw helper value of the wrong
width returns truncated. These are inferred helper conventions because
the text does not define a general object encoder error interface. Offer
file parsing instead follows the explicit section 6 boundaries.

A zero-filled transaction input means exactly that many zero bytes, then
normal decoding, including the size check first. This is an inferred
adapter convention. These operations maintain no account maps, so they
infer no state defaults or balance-map behavior.

Protocol rates, surcharges, widths, sizes, limits, tags and Unicode ranges
come from the supplied specification. The existing Bech32m alphabet,
polymod constants and prefix expansion implement the named encoding.
No external code or network source was consulted for this round.

## 6. Name spaces and expanded records

Section 3 now fixes the space rule. Reading A rejects leading, trailing
and consecutive U+0020 and the six listed groups of other space separators.
It keeps the exact UTF-8 bytes. It applies no normalization. The previous
reading omitted these checks. The revised records follow the text.
All 396 field, 943 body, 223 id, 187 fee and 40 offer-file records agree.
The new address-code and key_address_mismatch records need no further fix.

## 7. Loader order inside one entry (section 7, "Order of the checks", with config.md)

The amended text puts the type of every key of this layer, and of every name
inside `dynamicFees.addonBytes`, before this layer's value rules of the same
entry. Sentence: "(a) ... `config.md`'s checks of the entry come first, in its
order (the key names in file order for `renamed_key` and `unknown_key`, a
missing `height`, then the values in the order of its key table, the type of
every key of this layer and every name inside `dynamicFees.addonBytes`
included). Then this layer's value rules of the same entry: rule 1 ...; then
the ranges of rules 6 and 5". Rule 1 itself: "Any value that is not a boolean
... is `bad_value` by the table of `config.md`, before this rule." My earlier
reader tested a switch as `true` first and merged type and layer range checks
per key; it now makes these passes per entry:

1. key names in file order: an old name is `renamed_key`; a name in the
   namespaces `seedbed.`, `timeLocks.`, `htlc.` or `dynamicFees.addonBytes.`
   that no table names is `unknown_key` (`seedbed.lifecycle`,
   `timeLocks.maxEntry`). Keys of other namespaces are not judged (adapter
   boundary, unchanged).
2. height; 3. types and the ranges config.md gives, in table order (addonBytes
   names 0 to 2^40, switches boolean, the three parameters an integer from
   -2^63 to 2^64 - 1; failure is `bad_value`, so 2^64 for the entry minimum is
   `bad_value`, not `min_entry_out_of_range`, and 0 or '1' for a switch is
   `bad_value`); 4. rule 1 per switch; 5. ranges of rule 6 then rule 5.

Inferred, not stated: an unknown name is examined before any value of the same
entry (a flattened set has no object to examine "with the other names"); the
twenty-three legal names and the ten old names of config.md are the sets used.
Where an unknown name and a bad value share an entry the text's own sentence
("a bad value of an earlier key of the table is reported before an unknown name
inside this object") could instead order them by table position; the vectors
carry no entry that has both, so this stays a reading and is not a difference.
