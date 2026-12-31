# Primitives

The basic forms that every other structure is built from. Conventions (little-endian integers,
`TH`, `SM`, strict decoding) and the tag registry are in `README.md`. Whitepaper sections:
"Post-quantum cryptography" and "Accounts, transactions and native assets".

## Signature scheme and keys

ML-DSA-65 (FIPS 204, NIST security category 3) is the only signature scheme. It signs in pure mode
with an empty context string. Production signing is hedged; deterministic signing exists only in
test tooling and in the development-network genesis builder, and no release build can sign
deterministically.

| Item | Value |
|---|---|
| Scheme id | `u8` `0x02` for ML-DSA-65. `0x00` appears only as the empty block witness of the genesis block (see "Block witness"). Every other value, including `0x01`, is refused (`bad_scheme`) |
| Public key | 1,952 bytes: `ρ` (32 bytes) ‖ `t1` (1,920 bytes) |
| Signature | 3,309 bytes |
| Weak key | A key whose `t1` part (bytes 32 to 1,951) is all zero bytes is refused (`key_t1_zero`) |

Any other 1,952-byte string is a well-formed public key for the purposes of this specification: the
checks here are on shape. Whether a signature verifies under a key is decided by FIPS 204 and is
not restated here.

**Public key in a body.** `u8 scheme ‖ u16 key_len ‖ key`, with `key_len` exactly 1,952. Refusals,
in order: `bad_scheme`, `bad_key_length`, `key_t1_zero`.

**Key identity.** `key_id = TH("heartwood/key-id/v1", u8 scheme ‖ key)`. It identifies a key in the
uniqueness rules of `operations.md` and in the key index of `state.md`.

**Node identity.** `node_id = TH("heartwood/node-id/v1", u8 scheme ‖ node key)`. It differs from the
key id of the same key, so the two cannot be confused (see `wire.md`).

**Key roles.** One enumeration, used by proofs of possession, validator registration slots and
key updates:

| Role | Name | Held by | Signs |
|---:|---|---|---|
| 0 | Account key | The operator's wallet | The account's transactions |
| 1 | Second key | The operator's wallet | Co-signs every transaction of an account that has one |
| 2 | Consensus key | The forger | Blocks and online attestations; never transactions |
| 3 | Node key | The relay | The transport handshake; its hash is the node's identity |

A role byte is read as follows. Role 4 was used by an earlier format and is retired: no key has it
and a body that names it is refused (`retired_role`). Every other value above 3 is refused
(`unknown_role`). A role from 0 to 3 that is not allowed in the place it appears is refused by the
rule of that place (`role_mismatch`, `operations.md`). The role of a key is not stored with the key
bytes: it is the slot, the target or the proof body that names it.

## Address

An address is 32 bytes:

```text
address = TH("heartwood/address/v1", u8 scheme ‖ public key bytes)
```

where `public key bytes` are the 1,952 raw key bytes (without a length prefix). The all-zero
address is a normal address value; it is the `sender` of the genesis issuance and the `producer`
of the genesis block, and no key hashes to it in practice.

**Address text.** Bech32m, defined by BIP-350 (checksum constant `0x2bc830a3`):
`prefix ‖ "1" ‖ 52 data symbols ‖ 6 checksum symbols`. The data are the 32 address bytes regrouped
from 8-bit to 5-bit groups, most significant bit first, with zero padding: 256 bits give 52 symbols
of which the last carries 4 padding bits. There is no version symbol. The prefix is `ice` on
mainnet and `tice` on every other network (62 and 63 characters). Text is written in lowercase.

The checksum is computed over the prefix expanded as BIP-350 defines it and the data symbols; the
Bech32 alphabet is `qpzry9x8gf2tvdw0s3jn54khce6mua7l`. The separator is the last `1` of the text.

Parsing, with the first failing check naming the refusal in this order:

| Order | Check | Refusal |
|---:|---|---|
| 1 | Both an ASCII upper case letter and an ASCII lower case letter occur (all-uppercase text is accepted and read as lowercase; letters outside ASCII do not count here, rule 2 refuses them) | `mixed_case` |
| 2 | A character outside 33 to 126, no `1` separator, an empty prefix, fewer than 6 data characters, a data character outside the Bech32 alphabet, or more than 90 characters | `bad_format` |
| 3 | The Bech32m checksum does not verify | `bad_checksum` |
| 4 | The prefix is `ice` or `tice` but not the one the network expects | `wrong_network` |
| 4 | The prefix is anything else | `bad_format` |
| 5 | The data are not 52 symbols | `bad_length` |
| 6 | The 4 padding bits of the last symbol are not zero | `bad_padding` |

```example identities
key = example key alice
address = 766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724
key_id = fdd8a2856015d81b281ad3d413cc17b495756a22c2644ff89bd43b654957c3fa
node_id = d3ccd06b5ab6a46faf27f746eda8af0f36ddefe0a01c1aeb514901dc7b0b0665
address_text_mainnet = ice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujq9delzh
address_text_other = tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry
```

```example address_text
zero_address_mainnet = ice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdauwdc
zero_address_other = tice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mcvt
ascending_address_mainnet = ice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0syfhvdp
ascending_address_other = tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj
mainnet_length = 62
other_length = 63
```

```example address_text_refusals
good_text = tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj
valid_lowercase = accepted
valid_uppercase = accepted
checksum_flipped = bad_checksum
mixed_case = mixed_case
padding_set = bad_padding
31_bytes = bad_length
mainnet_prefix_on_other_network = wrong_network
unknown_prefix = bad_format
no_separator = bad_format
empty = bad_format
```

The BIP-350 test strings, valid and invalid, are part of the vectors (class `I01`). A 21-byte
address, a Base58 or Base58Check string and any other form of an address are text that fails the
rules above.

## Scalar types

| Item | Encoding | Meaning |
|---|---|---|
| Height | `u32` | The number of a block; the genesis block is height 1 |
| Round | `u32` | The number of a forging round |
| Nonce | `u64` | An account's count of its transactions; a transaction carries the sender's nonce plus 1 |
| Timestamp | `u32` | Seconds since the network's epoch (`config.md`); the genesis block's timestamp is 0 |
| Chain id | `u64` | See `README.md` |

## Asset id

An asset id is 32 bytes. ROOT, the native token, has the reserved id of 32 zero bytes. A request
that names no asset means ROOT. Operations accept only ROOT where `seedbed.assets` is not in force;
a body that names another asset id is refused there (`asset_not_accepted`).

**Text form.** In JSON, configuration and the API an asset id is 64 lowercase hexadecimal digits (the
**Hexadecimal text** rule below). Reading it is judged in this order: a character outside `0-9a-f`
(an upper-case digit, a space, a line feed, the prefix `0x` included) is `bad_hex`; then any other
length than 64 characters (the empty text and every odd length included) is `bad_length`. The text of
ROOT is 64 zeros.

**Hexadecimal text.** Every hash, id, key and signature in JSON and in the API is lowercase hexadecimal,
two digits per byte. The same two codes serve every such field. A character outside `0-9a-f` is
`bad_hex`, whatever the length. For a field of fixed size (an asset id, a transaction id, a block id: 32
bytes) a text of any other length than twice the size is `bad_length`, odd lengths and the empty text
included; for a field of variable size (a public key, a signature, a proof) a text of odd length is
`bad_hex`, and the length of the decoded bytes is judged by the decoder of the field
(`bad_key_length`, `bad_signature_length`). The characters are judged before the length.

## Amount

An amount is a `u128` count of base units. ROOT has 18 decimals: 1 ROOT is 10^18 base units, and
the genesis supply of 100,000,000 ROOT is 10^26 base units.

**Text form.** In JSON, configuration and the API an amount is a decimal string of base units:
ASCII digits only, no sign, no leading zero (the string `0` is the only string that starts with
`0`), no exponent, no fraction, no whitespace, and not above 2^128 − 1. A string that breaks the
digit rules is `bad_amount_text`; a well-formed string above 2^128 − 1 is `amount_overflow`.
The digit rules are checked over the whole string whatever its length, and a string of more than 39
digits is above 2^128 − 1 without being converted: a string of 5,000 digits is `amount_overflow` (or
`bad_amount_text` when it starts with `0`), never a crash or a different code.

```example amounts
'0' = accepted
'1' = accepted
'1000000000000000000' = accepted
'340282366920938463463374607431768211455' = accepted
'340282366920938463463374607431768211456' = amount_overflow
'01' = bad_amount_text
'-1' = bad_amount_text
'1e3' = bad_amount_text
'+1' = bad_amount_text
'' = bad_amount_text
' 1' = bad_amount_text
'1.0' = bad_amount_text
'9' repeated 5000 times = amount_overflow
'0' then '9' repeated 4999 times = bad_amount_text
```

## Name

A name is 1 to 20 bytes, each a lowercase ASCII letter `a` to `z`; encoded as `u8 len ‖ bytes`.
A name of any other length or with any other byte is refused (`bad_name`). Further rules (reserved
names, banned words) are in `names.md`.

```example names
'alice' = accepted
'a' = accepted
'abcdefghijklmnopqrst' = accepted
'abcdefghijklmnopqrstu' = bad_name
'' = bad_name
'Alice' = bad_name
'alice1' = bad_name
'al-ice' = bad_name
'al ice' = bad_name
```

## Memo

`u8 len ‖ bytes`, 0 to 255 bytes of well-formed UTF-8 (`bad_utf8` otherwise). A memo is
free-form text, never executable, never interpreted by consensus, and is covered by the transaction
id. Bytes that are not text (a destination written for another system, for instance) are carried
by the operation that needs them as text inside the same limit; the form of that text is the operation's.

## Witness

A transaction carries its signatures in a witness `W`:

```text
W = u8 count ‖ count × entry
entry = u8 scheme ‖ u8 member ‖ u16 key_len ‖ key_len bytes ‖ u16 sig_len ‖ sig_len bytes
```

- `count` is 1 to 5, the milestone's `multisig.maxKeys` (`witness_count_zero`,
  `witness_count_high`). Genesis issuance and `EVIDENCE` have a count of 0. The signatures for
  `EVIDENCE` are in its body (`transactions.md`, `operations.md`).
- `scheme` is `0x02` (`bad_scheme`). `sig_len` is 3,309 (`bad_signature_length`).
- `member` is the index of the signer: 0 is the account key and 1 is the second key; for a
  multisig account it is the index of the member key. Members are strictly increasing
  (`member_order`) and below the milestone's `multisig.maxKeys` (`member_out_of_range`), the same
  bound as `count`. The witness embedded in a `NAME_CLAIM` (`operations.md`) is read with the same two
  bounds.
- `key_len` is 0 or 1,952 (`bad_key_length` otherwise). It is 1,952 only for the first entry of a
  transaction whose nonce is 1, which carries the account key. The rules for the carried key are in
  `transactions.md` (`key_missing`, `key_not_allowed`, `key_address_mismatch`).

An entry without a carried key is `1 + 1 + 2 + 2 + 3,309 = 3,315` bytes. A witness of one such
entry is 3,316 bytes with its count byte, and each further entry adds 3,315 bytes. A carried key
adds 1,952 bytes to the first entry.

```example witness_framing
count = 01
entry_scheme = 02
entry_member = 00
entry_key_len_without_key = 0000
entry_key_len_with_key = a007
entry_sig_len = ed0c
entry_without_key = 3315
witness_one_entry = 3316
witness_one_entry_with_key = 5268
witness_two_entries = 6631
witness_three_entries = 9946
witness_five_entries = 16576
block_witness_length = 3312
block_witness_prefix = 02ed0c
block_witness_genesis = 000000
```

**Block witness.** `u8 scheme ‖ u16 sig_len ‖ signature`, 3,312 bytes. At height 1 it is exactly
the three bytes `00 00 00` and is valid nowhere else.

## Example keys

The worked examples use keys that are not signing keys. For a text label,

```text
stream(seed, n) = first n bytes of  SHA-256(seed ‖ u32(0)) ‖ SHA-256(seed ‖ u32(1)) ‖ …
example key for a label = stream("spec-example/key/" ‖ label, 1952)
```

Such a string has the shape of an ML-DSA-65 public key and passes every structural check above, but
nobody holds a secret key for it, and nothing in this specification signs with it. A label names
the key in the examples: `alice` is the key stream seeded with `spec-example/key/alice`.

```example example_key
label = alice
seed_text = spec-example/key/alice
public_key_length = 1952
public_key_sha256 = 4a0d318208364ddfcc0f181c57149c819be1fd2e7521134594e6fb1648cd1b29
public_key_first_32 = 2e8eca0599422cf6ad0644703ebdf19774093c48507ab345cfdea5a8a64bcdc2
t1_all_zero = False
```

## Refusal codes of this file

`bad_scheme`, `bad_key_length`, `key_t1_zero`, `retired_role`, `unknown_role`,
`asset_not_accepted`, `bad_amount_text`, `amount_overflow`, `bad_name`, `bad_utf8`,
`witness_count_zero`, `witness_count_high`, `member_order`, `member_out_of_range`,
`bad_signature_length`, and, for address text, `mixed_case`, `bad_format`, `bad_checksum`,
`wrong_network`, `bad_length`, `bad_padding`.
