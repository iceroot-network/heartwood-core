# Verified-asset lists

A ticker proves nothing: only the AssetID identifies an asset, and consensus has no rule about look-alike symbols.
Wallets and the explorer therefore show a verified badge for an asset only when a list that the user trusts names its
AssetID. This file specifies the list format, schema `iceroot-verified-assets/1`. Lists are published and read
outside consensus. The IceRoot team publishes a curated list; anyone may publish a competing list and users can add
it; there is no signing key (see Verified-asset lists in the whitepaper).

Status: draft. The reference reader is `tools/seedbed-model/seedbed/docs.py`; the candidate vectors of class `ac-docs`
compare its refusal codes.

```example verified_list
document = {"entries":[{"assetId":"0000000000000000000000000000000000000000000000000000000000000001","name":"Gold","reason":"checked against the project's announcement","symbol":"GLD"},{"assetId":"0000000000000000000000000000000000000000000000000000000000000002","name":"Silver","symbol":"SLV"}],"name":"Example list","schema":"iceroot-verified-assets/1"}
entries = 2
sha256 = 33cdc0b76ecfa47abd15f5b57bc05e34f56c8f421621bb2134f5cb510e3d43af
badge_gold = True
badge_look_alike = False
unsorted_list_refused = entries_not_sorted
```

## The list

UTF-8 text without a byte order mark, one JSON object, at most 4 MiB, under the JSON rules of
`asset-metadata.md` (nesting of at most 4 levels counted as there, number tokens of at most 64 characters, no
duplicate member name, no `NaN` or `Infinity`) and its text rule: every text value is encodable as UTF-8, contains no
control character (not even a line feed) and none of the refused code points of `assets.md` section 3.

| Member | Required | Value | Refusal |
|---|---|---|---|
| `schema` | yes | the text `iceroot-verified-assets/1` | `missing_schema`, `unknown_schema` |
| `name` | yes | the list's name: text of 1 to 64 bytes | `bad_list` |
| `publisher` | no | text of 1 to 64 bytes | `bad_list` |
| `updated` | no | a UTC time as `YYYY-MM-DDThh:mm:ssZ` in ASCII digits, a real calendar date of the years 0001 to 9999 (the proleptic Gregorian calendar; the year 0000 is not a date), hours 00 to 23, minutes and seconds 00 to 59 (a leap second is not written) | `bad_list` |
| `entries` | yes | a list of at most 10,000 entries | `bad_entries` |

No other top-level member is allowed (`bad_list`): that check, together with a missing `name`, comes first, before the text
of `name`, `publisher` and `updated` and before `entries`, so a list with an extra member and a bad entry is `bad_list`.
The members are then judged in the order of the table, and a required member
that is missing is refused with the code of its own row (`bad_list` for `name`, `bad_entries` for `entries`), after the
members above it have passed. A `schema` that is not the text `iceroot-verified-assets/1`, whatever its type, is
`unknown_schema`; only an absent one is `missing_schema`. A text-rule failure in a top-level member is `bad_list` and in
an entry `bad_entry`. The JSON stage reports its refusals in reading order as `asset-metadata.md` says (`not_json`,
`bad_number`, `duplicate_key`, `not_an_object`, `too_deep`). Each entry:

| Member | Required | Value |
|---|---|---|
| `assetId` | yes | 64 lowercase hexadecimal digits |
| `name` | yes | the list's statement of the asset's name: it follows the name rules of `assets.md`, and need not equal the chain's current value |
| `symbol` | yes | the list's statement of the asset's symbol: it follows the symbol rules of `assets.md`, and need not equal the chain's current value |
| `reason` | no | text of 1 to 200 bytes: why the list vouches for the asset (an empty text is refused) |
| `date` | no | the date of the check as `YYYY-MM-DD` in ASCII digits, a real calendar date of the years 0001 to 9999 |

No other entry member is allowed (`bad_entry`). Entries are in ascending order of `assetId`, with no `assetId` twice
(`entries_not_sorted`, `duplicate_entry`), so two readers of one list get one answer and a list can be merged by a
single pass. Entries are examined in list order and each one completely before the next: its members and `assetId`
(`bad_entry`), then its place against the previous entry (`duplicate_entry`, `entries_not_sorted`), then its `name`,
`symbol`, `reason` and `date` (`bad_entry`). The first failure ends the check, so an entry that is out of order and
also has a bad name is `entries_not_sorted`, and an out-of-order entry before an invalid one is `entries_not_sorted`.

## The badge

A wallet shows the verified badge for an asset exactly when some trusted list has an entry with the asset's
`assetId`. The name and the symbol of the entry are the list's statement of what the asset is called: when they
differ from the chain's, the wallet still shows the badge for the AssetID, and shows the difference as a warning.
The reader's answer for an asset that a list names is `verified`, `name_matches` and `symbol_matches` (the entry's
name and symbol equal to the chain's, compared as exact strings with no normalisation) and the entry's `reason` (`null`
when the entry has none); for an asset that no list names it is `verified` false. The input of the badge is a list that
passed the checks above; a list that failed is ignored whole. An asset that is not on any trusted list has no badge. Another asset with the same name and symbol under another
AssetID has no badge either, however alike it looks, and the wallet always shows the AssetID beside a symbol.

## Refusal codes

`document_too_large`, `not_utf8`, `bom`, `not_json`, `duplicate_key`, `not_an_object`, `too_deep`, `bad_number`, `missing_schema`,
`unknown_schema`, `bad_list`, `bad_entries`, `bad_entry`, `entries_not_sorted`, `duplicate_entry`.

A reader that meets any of them ignores the whole list and tells the user why. It never uses part of a list that
failed.
