# Independent document reading notes

There are 12 numbered entries. The reading uses only the three supplied
specifications and the vector README. It imports neither other reading.

## 1. Byte limits and transport

Metadata permits 65,536 bytes. Lists permit 4 times 1,024 times 1,024 bytes.
Limits include all whitespace. Size precedes UTF-8, then BOM, then JSON.
Fetch hashes exact bytes before parsing. A mismatch returns no claims.
The adapter expands trailing_spaces before checking the byte limit.
No transport is implemented or inferred.

## 2. JSON and numbers

The standard library checks RFC 8259 syntax. Hooks preserve number tokens
in a separate Number object. No number value is computed. The only token
test is length at most 64. Exponents such as 1e999 are valid. Constants
NaN and Infinity are refused as not_json. Duplicate keys are detected in
every object. The reading checks duplicates before constants, then the
top-level object, number length and depth. The text does not specify all
ties between simultaneous JSON failures. No supplied record resolves them.

## 3. Depth

Objects and arrays add one level. The top object is level 1. Scalars add
none. Four container levels are allowed. Unknown values follow this rule.
The library recursion guard can refuse extremely deep JSON as not_json
before the explicit too_deep check. No supplied record reaches that guard.

## 4. Text and names

All 22 refused ranges are transcribed from section 3, without Unicode
library properties. Every string and member name must encode as UTF-8.
Lone surrogates fail under the containing member's code. Only metadata
description permits LF. Entry names also apply the fixed space separator
list and the leading, trailing and repeated ASCII space rules. Names are
1 to 32 bytes. Symbols are 1 to 12 uppercase ASCII letters or digits.
There is no normalization. Other text does not inherit the name space rule.

## 5. Metadata order and extensions

Schema precedes member names, then website, description, logo, contact,
links, then extensions. Unknown top-level names use
[a-z][A-Za-z0-9]{0,31}. The first round of this reading used lowercase only, because the text said "letters and digits"; the
text was then made explicit (ASCII letters of either case) and the new vectors with capitals after the first letter
were added. Unknown values must be objects, and all nested names
and strings follow the text rule. Their meaning is ignored. Only known
members other than schema appear in fetched claims.

## 6. URLs, hashes and ordinary members

HTTPS URLs are 9 to 256 printable ASCII bytes without space. The first
host character cannot be slash, question mark or hash. No extra URL parser
requirements are inferred. Description is 1 to 1,000 bytes. Logo has exactly
uri and sha256. Hashes have 64 lowercase hex digits. Contact has one to
four named members, each 1 to 128 bytes. Links permit zero to 16 objects,
with exactly label and uri. Labels are 1 to 64 bytes. The exact link object
member set is read from the object shape shown in the table.

## 7. A member of an earlier draft

The `plannedMigration` member was removed from the specification. Its name is now an unknown top-level name: an object
value is ignored like any other extension, any other value is `bad_extension`. (This section replaces the earlier
reading of that member by a mechanical deletion, not by a new reading.)

## 8. List shape and dates

Only schema, name, publisher, updated and entries are allowed. Name and
publisher are 1 to 64 bytes. Entries is an array of zero to 10,000 objects.
Each entry has exactly the required fields plus optional reason and date.
Reason allows zero to 200 bytes. Dates require ASCII digits and a real
calendar date. Timestamps also require hours 00 to 23 and minutes and
seconds 00 to 59. The standard library calendar accepts years 0001 to 9999.
The text does not explicitly resolve year 0000; this reading refuses it.

## 9. Entry order and refusal precedence

Each entry is checked for shape and text before comparing its id with
previous ids. A repeated id gives duplicate_entry; a descending id gives
entries_not_sorted. A set detects nonadjacent repeats. The text does not
resolve all mixed invalid-entry and order failures. The listed vectors
agree with this ordering.

## 10. Badge and result conventions

The adapter takes one list as trusted and validates the whole list first.
A matching id returns verified, name_matches, symbol_matches and reason.
Absent reason becomes null. No matching id returns only verified false.
These JSON result keys and null conventions are adapter choices inferred
from the record shapes. The spec describes behavior, not the result shape.
Checks return sorted member names or an entry count and ok true. Refusals
return an error code. Fetch returns hash_matches, claims and reason, with
null reason on success and hash_mismatch on unequal hashes.

## 11. Vector difference

The first round: ac-docs:135 omitted entries and expected bad_list. This reading
returned bad_entries, because the entries row assigns bad_entries to that required member and there is no
separate missing-member code. The model followed another reading (bad_list). The text was then made explicit:
members are judged in the order of the table, and a missing required member is refused with the code of its own
row. The model and the vectors were changed to match this reading. No expected output was copied into the
implementation.
The initial absent-badge differences were result-shape mistakes and are fixed.

## 12. Example audit boundaries

check_examples parses every example block in assets.md. It re-encodes
bodies, builds size boundaries with the codecs, computes ids and fees,
and uses reading B for section hashes. Re-encoding a supplied body proves
codec agreement; it does not establish an independent source for its input.
Every missing derivation is listed. The other chain id, table hash byte
layout, transaction signing fixtures and digest state construction are not
defined in those examples. Synthetic signatures cannot be recovered from
a witness hash. These are audit gaps, not computed disagreements.
