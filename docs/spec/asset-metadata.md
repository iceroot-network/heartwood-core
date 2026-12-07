# The hosted metadata document of an asset

An asset's record on chain holds a metadata URI and a content hash (see `assets.md`). This file specifies the
document that the URI locates, schema `iceroot-asset-metadata/1`. Consensus never reads the document: it stores the
URI and the SHA-256 of the document, and nothing else. Wallets, the explorer and the SDKs read the document and show
what it says as claims of the issuer, and only when the hash of the bytes they fetched equals the hash on chain.
A matching hash says that the bytes are the ones the chain commits to. It does not say that the claims are true,
and it is not the approval of any list: the word "verified" is reserved for an asset that a trusted list names
(`verified-assets.md`), and a reader never uses it for a document.

Status: draft. A statement marked **Provisional** depends on a specification that is not yet final. The
reference reader is `tools/seedbed-model/seedbed/docs.py`; its refusal codes below are what the candidate vectors
(class `ac-docs`) compare.

## What a reader does

1. Fetch the bytes at the URI through its own transport. Consensus does not fetch.
2. Compute the SHA-256 of the exact bytes. If it differs from the content hash on chain, the document **does not
   match** the chain: show no claim from it, and say that the hosted document does not match the chain. The content hash
   is over the bytes as served, not over any normalisation of the JSON.
3. If it matches, read the document with the rules below. A document that breaks a rule is shown as
   unreadable, with the refusal code, and no claim is shown from it. The hash is compared before any other rule, so a
   document over the size limit whose hash differs is a mismatch, not `document_too_large`.
4. Show the claims as provided by the issuer. A claim is never a ledger fact: the name, symbol, decimals, supply
   and authorities come from the chain (see `docs/apps/asset-view.md`).

```example metadata_document
document = {"schema":"iceroot-asset-metadata/1","website":"https://example.org","description":"A fixed-supply token.","logo":{"uri":"https://example.org/logo.png","sha256":"abababababababababababababababababababababababababababababababab"}}
length = 229
content_hash = dc18c8899266d7eb24d33f67c5d48edf91309b7b9d84d763fdd9285364d2447b
members = description,logo,schema,website
hash_matches_for_the_right_bytes = True
hash_matches_with_one_byte_added = False
create_body_hex = 04476f6c6403474c440200ca9a3b000000000000000000000000011d0068747470733a2f2f6578616d706c652e6f72672f676f6c642e6a736f6edc18c8899266d7eb24d33f67c5d48edf91309b7b9d84d763fdd9285364d2447b0000
```

## The document

UTF-8 text without a byte order mark, a single JSON object (RFC 8259 syntax), at most 65,536 bytes, with no duplicate
member name in any object, no `NaN` or `Infinity`, and these rules, which apply to every part of the document,
members the reader does not know included:

- **Names.** Member names are compared after JSON escapes are decoded, so `"a"` and `"\u0061"` are one name
  (`duplicate_key`), and `"\u0073chema"` is the member `schema`.
- **Nesting.** Objects and lists count as levels; the top-level object is level 1 and a number, text, `true`, `false` or
  `null` adds no level. At most 4 levels (`too_deep`).
- **Numbers.** A number token has RFC 8259 syntax and at most 64 characters (`bad_number` above that). That is the only
  test: a reader never computes the value of a number it does not know, so `1e999` and `1e-999` are accepted like
  `1`, and no host language's integer or floating-point limits decide the answer.
- **Text.** Every text value and every member name is encodable as UTF-8 (so a JSON escape of a lone surrogate is
  refused), contains no control character (U+0000 to U+001F, U+007F), and none of the refused code points of
  `assets.md` section 3. The one exception: the `description` may contain line feeds (U+000A); no other member
  may. The refusal is the member's own code for a known member, `bad_extension` for an unknown one.

| Member | Required | Value | Refusal |
|---|---|---|---|
| `schema` | yes | the text `iceroot-asset-metadata/1` | `missing_schema`, `unknown_schema` |
| `website` | no | an `https://` URL: `https://` followed by a non-empty host (the first character after the scheme is not `/`, `?` or `#`), printable ASCII without space, 9 to 256 bytes in all | `bad_website` |
| `description` | no | text, 1 to 1,000 bytes; line feeds allowed | `bad_description` |
| `logo` | no | `{ "uri": <https URL as for `website`>, "sha256": <64 lowercase hexadecimal digits> }` and no other member; the hash is the SHA-256 of the image bytes | `bad_logo` |
| `contact` | no | an object with one to four of `email`, `web`, `x`, `chat`, each text of 1 to 128 bytes | `bad_contact` |
| `links` | no | a list of at most 16 objects `{ "label": <text of 1 to 64 bytes>, "uri": <https URL as for `website`> }` | `bad_links` |

The checks run in this order: the bytes (size, UTF-8, byte order mark), the JSON, `schema`, the names of all
members, then the known members in the order of the table, then the unknown members. The first failure names the
refusal. The JSON stage reports the first failure in reading order, from the first byte: a byte that breaks the syntax,
and `NaN`, `Infinity` and `-Infinity`, are `not_json` at that byte; a number token of more than 64 characters is
`bad_number` as soon as the token is read, so before a syntax error that comes later; a repeated member name is
`duplicate_key` when the object that holds it ends. Only when the whole text has been read: a top-level value that is
not an object (`not_an_object`), then the nesting (`too_deep`). There is no separate code for the constants. The byte and
JSON refusals are `document_too_large`, `not_utf8`, `bom`, `not_json`, `duplicate_key`, `not_an_object`, `bad_number` and `too_deep`.

The members `website` and `logo.uri` and the values of `links` are tested by the rules of the table only: after the
scheme `https://` the host is not examined further, so `https://:80` and `https://@x` pass, and the scheme is written in
lower case. Lengths are counted in bytes of UTF-8. A `schema` member that is not the text `iceroot-asset-metadata/1`,
whatever its type, is `unknown_schema`; only an absent `schema` is `missing_schema`. A text-rule failure anywhere in a
known member's value gives the member's own code. The unknown members are examined in document order, and the first
that fails names the refusal; all member names are examined before any value.

### Members that a reader does not know

A reader of version 1 ignores the meaning of a top-level member it does not know when the value is an object. The
member name must start with a lowercase ASCII letter and have at most 32 characters in all, each an ASCII letter of either
case or a digit (`bad_member_name` otherwise);
a value that is not an object is refused (`bad_extension`); the member still obeys the syntax, number and text rules
above, which are checked as if the reader knew it (`bad_extension`). Unknown members are covered by the content hash
like every other byte, are never shown, never change how the known members are read, and never give anything in
the document the standing of a ledger fact or of a list's statement: a reader that learns a new member in a later
revision shows what it holds as an issuer claim like the rest. This lets a later revision of the
schema add an object (for example, a description of how an asset is distributed) without a new schema number, while
readers of this version keep their strict reading of everything they know.

An earlier draft defined a top-level member `plannedMigration`; it is not defined. A document that carries a member of
that name with an object value is read as any other unknown member, and a value that is not an object is `bad_extension`.

## What the hash means

A reader's answer for fetched bytes is `hash_matches` (true or false), the claims it may show, and a reason. It is
never called "verified". The claims of a document whose hash matches and which is readable are its known members except
`schema` (`website`, `description`, `logo`, `contact`, `links`), never an unknown member, with the reason null; for a
document that matches but is unreadable the claims are null and the reason is the refusal code of the document; for a
hash that differs the claims are null and the reason is `hash_mismatch`, which is the answer of a fetch and not a refusal
code of the document. Show claims of a document whose hash matches as claims of the issuer, even when the
issuer's text says that the asset is official or approved.

An issuer computes the SHA-256 of the file it hosts and puts that hash on chain in `ASSET_CREATE` or
`ASSET_METADATA_UPDATE`, together with the URI. A change to the hosted file, even of one byte, makes a reader
refuse to show its claims until the issuer updates the hash on chain with the asset authority.

## Refusal codes

`document_too_large`, `not_utf8`, `bom`, `not_json`, `duplicate_key`, `not_an_object`, `too_deep`, `missing_schema`,
`unknown_schema`, `bad_member_name`, `bad_website`, `bad_description`, `bad_logo`, `bad_contact`, `bad_links`,
`bad_extension`, `bad_number`. A fetch adds the reason `hash_mismatch` (above).
