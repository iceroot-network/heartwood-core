# Fees

Every transaction pays a fee in ROOT, whatever asset it moves. This file defines the floor a fee must
reach, the constants that set it, how a paid fee is divided, and the fee of every operation at its
usual size. Amounts are base units of ROOT (1 ROOT = 10^18 base units); sizes are bytes.

## 1. The floor

For a transaction `T` (the unsigned bytes `U` followed by the witness `W`, `transactions.md`) of type
`type`:

```text
size    = max( len(T) − witnessAllowance × w , 0 )
floor   = ( addonBytes[type] × units + ⌈ size / 2 ⌉ ) × minFee
```

| Symbol | Meaning | Unit and range |
|---|---|---|
| `len(T)` | the length of the whole transaction, witness and memo included | bytes, at most `block.maxTransactionBytes` (32,768) |
| `w` | the number of ML-DSA-65 signatures in `T` (section 2) | count, 1 to 9 above height 1 for a transaction with a sender; a swap counts the signatures of its embedded offer in `w`, so a swap can have up to 9 (5 + 4, the largest that fits `block.maxTransactionBytes`) |
| `witnessAllowance` | the milestone value `dynamicFees.witnessAllowance["ml-dsa-65"]`: free bytes per signature; 3,000 | bytes per signature |
| `addonBytes[type]` | the operation's surcharge, in bytes (section 3) | bytes, an integer from 0 |
| `units` | how many times the surcharge is paid: 1 for every type but `TIME_LOCK_TRANSFER`, which has one per entry (`assets.md` section 2) | count, 1 or more |
| `minFee` | the base rate, `dynamicFees.minFee` | base units per unit of the formula, an integer above 0 |
| `⌈ x / 2 ⌉` | rounds up when `x` is odd | |

- All of it is computed in checked `u128` arithmetic. A transaction is valid only if its `fee` is at
  least the floor (`fee_too_low`); any larger fee is valid and is divided as section 4 says. A
  milestone whose parameters make the floor of a 32,768-byte transaction overflow `u128` is refused
  when it is loaded; if the product overflows at run time the refusal is `amount_overflow`.
- The floor is applied to every transaction above height 1 that has a sender. There is no switch that turns it off.
- **Zero floor.** The floor of a ROOT `BURN` and of a `VALIDATOR_RESIGN` is 0, whatever their size. A
  transaction with a floor of 0 may carry a fee of 0.
- **Height 1.** The fee of every transaction of the genesis block MUST be 0 (`genesis_fee`); no floor
  and no surcharge applies there (`operations.md`, section 8).
- **Evidence.** The fee of an `EVIDENCE` (`operations.md`) is 0 (`fee_not_zero`, `transactions.md`): it
  has no sender to pay one. No floor and no surcharge applies to it.
- The fee is always in ROOT, even for the transfer of another asset. A holder with no ROOT cannot
  move an asset until they obtain some; issuers may include ROOT in their distributions, which is
  practice, not a rule.

## 2. Counting the signatures `w`

`w` counts every ML-DSA-65 signature in `T`, each once, read from the typed fields and the declared
scheme, never by scanning for signature-sized bytes:

- each entry of the witness `W`;
- each proof of possession in the body;
- each entry of the holder's authorization inside a `NAME_CLAIM`;
- each entry of the offer's witness inside a `SWAP` (`assets.md` section 4.9).

A signature carried inside the body counts like a signature in the witness, so a bytes allowance is
given for every signature, wherever it sits. In general `w` is the count of the signatures of the
transaction and of every signed object its body carries; a `SWAP` carries the maker's offer with
its own witness, and those signatures are counted too (`assets.md` section 8).

| Operation | Entries in `W` | Proofs in the body | Entries of an embedded witness | `w` for a one-key account |
|---|---|---|---|---|
| `TRANSFER`, `BURN`, `VOTE`, `VALIDATOR_RESIGN`, `NAME_REGISTER`, `SHARE_DECLARE`, `ASSET_CREATE`, `ASSET_METADATA_UPDATE`, `AUTHORITY_PROPOSE`, `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE`, `TIME_LOCK_TRANSFER`, `TIME_LOCK_CLAIM`, `HTLC_LOCK`, `HTLC_CLAIM`, `HTLC_REFUND`, `ASSET_EXIT` | 1 to 5 | 0 | 0 | 1 |
| `MULTISIG_REGISTER` | 1 to 5 | 0 | 0 | 1 |
| `SECOND_KEY_REGISTER`, `KEY_ROTATE`, `VALIDATOR_UPDATE` | 1 to 5 | 1 | 0 | 2 |
| `VALIDATOR_REGISTER` | 1 to 5 | 2 | 0 | 3 |
| `NAME_CLAIM` | 1 (the claimant) | 0 | 1 to 5 (the holder's authorization) | 2 for a one-key holder |
| `SWAP` | 1 to 5 (the taker) | 0 | 1 to 5 (the maker's offer) | 2 for a one-key maker and taker |
| `EVIDENCE` | 0 (count 0) | 0 | 0 | none: the two header witnesses of its body are not counted; it pays no fee |

A second key adds one entry to `W` for every operation of the account, and a multisig account adds
as many as its signers.

## 3. Constants and surcharges

### 3.1 The base rate and the allowance

| Parameter | Value | Note |
|---|---|---|
| `minFee` | 31,250,000,000,000 (3.125 × 10^13) base units | the base rate: a one-recipient transfer pays about 0.0099 ROOT |
| `witnessAllowance["ml-dsa-65"]` | 3,000 bytes per signature | kept at the fresh genesis; provisional and set by a milestone |
| `feeBasisPoints` | 9,000 | section 4 |
| `burn.minimumAmount` | 20,000,000,000,000,000 (0.02 ROOT) | a ROOT `BURN` below it is `burn_below_minimum` |

The amounts in ROOT of this file are rounded where they say so; section 5 has the exact values. Every surcharge is
an exact whole number of bytes at this rate. The values of this section are those of the first milestone entry;
the entry of a later network sets its own.

### 3.2 `addonBytes` by operation

A surcharge of `S` base units is `addonBytes = S / minFee`, which is exact at the stated `minFee`.

| Operation | Milestone key | `addonBytes` | Surcharge |
|---|---|---:|---|
| `TRANSFER` | `transfer` | 85 | |
| `SECOND_KEY_REGISTER` | `secondKeyRegister` | 99 | |
| `KEY_ROTATE` | `keyRotate` | 99 | |
| `MULTISIG_REGISTER` | `multiSignature` | 16 | |
| `VOTE` | `vote` | 98 | |
| `VALIDATOR_UPDATE` | `validatorUpdate` | 0 | |
| `VALIDATOR_REGISTER` | `validatorRegistration` | 8,000,000 | 250 ROOT |
| `NAME_REGISTER` | `nameRegister` | 4,000,000 | 125 ROOT |
| `NAME_CLAIM` | `nameClaim` | 4,000,000 | 125 ROOT |
| `SHARE_DECLARE` | `shareDeclare` | 800,000 | 25 ROOT |
| `ASSET_CREATE` | `assetCreate` | 2,400,000 | 75 ROOT |
| `ASSET_METADATA_UPDATE` | `assetMetadataUpdate` | 32,000 | 1 ROOT |
| `AUTHORITY_PROPOSE` | `authorityPropose` | 32,000 | 1 ROOT |
| `AUTHORITY_ACCEPT` | `authorityAccept` | 32,000 | 1 ROOT |
| `AUTHORITY_CANCEL` | `authorityCancel` | 32,000 | 1 ROOT |
| `AUTHORITY_RENOUNCE` | `authorityRenounce` | 32,000 | 1 ROOT |
| `TIME_LOCK_TRANSFER` | `timeLockTransfer` | 32,000 | 1 ROOT per entry |
| `TIME_LOCK_CLAIM` | `timeLockClaim` | 0 | 0 |
| `HTLC_LOCK` | `htlcLock` | 32,000 | 1 ROOT |
| `HTLC_CLAIM` | `htlcClaim` | 0 | 0 |
| `HTLC_REFUND` | `htlcRefund` | 0 | 0 |
| `SWAP` | `swap` | 0 | 0 |
| `ASSET_EXIT` | `assetExit` | 0 | 0 |
| `BURN` (ROOT), `VALIDATOR_RESIGN` | none | the floor is 0 | |
| `BURN` (another asset, where the asset layer is in force, `assets.md` section 2) | none | the surcharge is 0 and the floor is the size term alone | |
| `GENESIS_ISSUE`, and every genesis transaction | none | the fee is 0 | |
| `EVIDENCE` | none | the fee is 0 | |

The `addonBytes` of the six identity-layer rows without a surcharge in ROOT are fixed numbers of bytes, and the five asset-layer rows with a surcharge of 0 have `addonBytes` 0. The other surcharges are fixed in ROOT (250, 125, 125, 25, 75 and 1 ROOT, the last per entry for `TIME_LOCK_TRANSFER`) and are
expressed in bytes at `minFee` (`assets.md` section 8).

## 4. The burn split

Every fee, surcharges included, is divided the same way:

```text
burned   = ⌊ fee × feeBasisPoints / 10,000 ⌋        the product is computed in 256 bits
producer = fee − burned
```

with `feeBasisPoints` 9,000. The burned part is destroyed and is added to ROOT's `burned` counter;
the rest is paid to the producing validator in the block's economic results (`economics.md`). The
burned part is derived by every node and is not a signed field. The division is of the fee actually
paid, not of the floor. Fees are never divided into donations. A fee of 1 base unit burns 0 and pays 1
to the producer; a fee of 10 burns 9 and pays 1.

## 5. Worked fees

A first transaction pays for the key it carries; later transactions do not. The sizes below come from
the layouts of `operations.md` and `transactions.md`: a witness entry without a key is 3,315 bytes, a
witness has one more byte for its count, and a carried key adds 1,952 bytes. The floors are at
`minFee` 3.125 × 10^13.

| Transaction | `len(T)` | `w` | `addonBytes` | Floor in `minFee` units | Floor in ROOT |
|---|---:|---:|---:|---:|---|
| `TRANSFER`, one recipient, key on record | 3,462 | 1 | 85 | 316 | 0.009875 |
| the same as the account's first transaction | 5,414 | 1 | 85 | 1,292 | 0.040375 |
| the same with a second key | 6,777 | 2 | 85 | 474 | 0.0148125 |
| the same, 3-of-5 multisig payment | 10,092 | 3 | 85 | 631 | 0.01971875 |
| `TRANSFER`, two recipients, memo "hi" (the example of `operations.md`) | 3,512 | 1 | 85 | 341 | 0.01065625 |
| `VOTE`, 20 entries of one-letter names | 3,461 | 1 | 98 | 329 | 0.01028125 |
| `VOTE`, 53 entries of 20-letter names | 4,600 | 1 | 98 | 898 | 0.0280625 |
| `SECOND_KEY_REGISTER` | 8,646 | 2 | 99 | 1,422 | 0.0444375 |
| `KEY_ROTATE` of the account key | 8,647 | 2 | 99 | 1,423 | 0.04446875 |
| `VALIDATOR_UPDATE` | 8,647 | 2 | 0 | 1,324 | 0.041375 |
| `MULTISIG_REGISTER`, 2-of-3 | 9,247 | 1 | 16 | 3,140 | 0.098125 |
| `MULTISIG_REGISTER`, 3-of-5 | 13,157 | 1 | 16 | 5,095 | 0.15921875 |
| `SHARE_DECLARE` | 3,415 | 1 | 800,000 | 800,208 | 25.006500 |
| `NAME_REGISTER` of "alice" | 3,386 | 1 | 4,000,000 | 4,000,193 | 125.00603125 |
| `NAME_CLAIM` of "alice", one-key holder | 8,698 | 2 | 4,000,000 | 4,001,349 | 125.04215625 |
| `VALIDATOR_REGISTER`, 10-letter name, key on record | 13,925 | 3 | 8,000,000 | 8,002,463 | 250.07696875 |
| the same as the account's first transaction | 15,877 | 3 | 8,000,000 | 8,003,439 | 250.10746875 |
| `BURN`, `VALIDATOR_RESIGN` | any | | | 0 | 0 |

Worked in full, the first row: `len(T)` 3,462 − 1 × 3,000 = 462; ⌈462 / 2⌉ = 231; 85 + 231 = 316; 316 ×
31,250,000,000,000 = 9,875,000,000,000,000 base units = 0.009875 ROOT. Of a fee of exactly that
amount, ⌊9,875,000,000,000,000 × 9,000 / 10,000⌋ = 8,887,500,000,000,000 is burned and
987,500,000,000,000 goes to the producer.

Filling a day of blocks (10,800 blocks of 8 seconds, 150 transactions each) with 3-of-5 payments is
1,620,000 payments at 631 units, 1,022,220,000 units, which is 31,944.375 ROOT, of which
90 per cent is burned.

## 6. Pool admission (not consensus)

A node's pool computes the same floor and refuses a transaction below it before it verifies a
signature (stages 3 and 4 of `operations.md` need no signature). A pool may demand more than the
floor; a block producer may order by fee. Neither changes what a valid block is.

## 7. Refusal codes of this file

`fee_too_low` (the fee is below the floor), `genesis_fee` (a genesis transaction has a fee other than
0), `amount_overflow` (a floor, a sum or a fee does not fit `u128`), and, from `transactions.md`,
`bad_amount_text` for an amount written in text.
