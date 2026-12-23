# Votes

ROOT holders elect validators by voting. This file gives the vote body, the rules a vote must meet,
the vote weight, the supply threshold and how ranking affects eligibility and seating.
See `economics.md` for rewards by rank and `state.md` for stored records.

Amounts are base units of ROOT (1 ROOT = 10^18 base units). A basis point is 1/10,000 of an account's
weight.

## 1. The vote operation

`VOTE` is type group 2, type 2 (`operations.md`). Its body is

```text
u8 n ‖ n × ( u8 name_len ‖ [name_len] name ‖ u16 basis_points )
```

The milestone values in force at the block's height. The four `vote.` keys below are the members of the one `vote` object of the
milestone file (`config.md`), which carries all four; a milestone file that names one of them as a key of its own is refused
(`unknown_key`).

| Value | Key | At the fresh genesis | Unit |
|---|---|---:|---|
| fewest entries in a vote that names validators | `vote.minEntries` | 20 | count |
| most entries | `vote.maxEntries` | 53 (the number of seats) | count |
| most basis points for one validator | `vote.maxBasisPointsPerValidator` | 500 | basis points of the voter's weight |
| most bytes of the body | `vote.maxContentBytes` | 1,280 | bytes |
| share of the supply above which an account carries no weight | `voteWeight.supplyThresholdBasisPoints` | 500 | basis points of ROOT's supply |

The public testnet milestones deliberately set `vote.minEntries` to 0 as a testnet exception.
Mainnet uses 20 at the fresh genesis.

### 1.1 Decoding, in byte order

| Step | Check | Refusal |
|---:|---|---|
| 1 | `n` is 0 (a withdrawal: nothing follows and the rest of this table does not apply), or `vote.minEntries` to `vote.maxEntries`; judged before any entry is read | `count_out_of_range` |
| 2 | for each entry: the name follows the syntax of `names.md` (1 to 20 letters) | `bad_name` |
| 3 | `basis_points` is 1 to `vote.maxBasisPointsPerValidator` | `vote_share_range` |
| 4 | the name is greater than the previous entry's name, comparing bytes (a name sorts before every name that begins with it); so no validator appears twice | `not_increasing` |
| 5 | after the last entry: the body, from `n` through the last entry, is at most `vote.maxContentBytes` bytes | `vote_too_large` |
| 6 | the entries sum to exactly 10,000 | `vote_sum` |

Because each entry is at most 500 basis points and a non-empty vote sums to 10,000, a vote names at
least 20 validators. With at most 53 entries and names of at most 20 letters the body is at most
1 + 53 × 23 = 1,220 bytes, so step 5 never refuses under the values above; it guards a later
milestone value. The body of a withdrawal is the single byte `00`.

### 1.2 State rules

The state rules are VO-1 to VO-4 of `operations.md`; in words:

1. A validator account cannot vote: the sender is not a registered validator that has not resigned
   permanently (`validator_cannot_vote`). A temporary resignation keeps the restriction; a permanent one
   ends it, and the account may vote again.
2. A withdrawal (`n` = 0) needs an existing vote (`no_vote_to_withdraw`).
3. A vote identical to the account's current vote is refused (`vote_unchanged`).
4. Every name is a registered validator, whatever its status (`unknown_validator`). A resigned
   validator can receive votes and stays outside the active ranking (section 4).
5. Registration as a validator is refused while the account has a vote (`has_active_vote`).
6. The genesis block carries no vote, so every genesis validator starts with zero weight.

Voting locks or bonds nothing. A vote has no expiry: it stays until the account replaces or withdraws
it.

## 2. Vote weight

The weight an account gives is its liquid ROOT balance, split over the validators it votes for. Only
ROOT carries weight, and every change to a voter's balance changes its weight. An account that holds
units in escrow (a later release) counts only its liquid balance.

**The split.** Let `B` be the voter's ROOT balance and the vote's entries, in body order (which is
ascending order of the validators' names), have basis points `p_1 … p_n`. Entry `i` receives

```text
share_i = ⌊ B × p_i / 10,000 ⌋          the product is computed in 256 bits
```

and the units left over, `r = B − Σ share_i`, which is fewer than `n`, go one each to the first `r`
entries in body order. The sum of the shares is exactly `B`.

**A validator's weight.** The weight of validator `V` is the sum of the shares for `V` over every
voting account that is *eligible*. An account is eligible when

1. it is not a validator account (a registered validator that has not resigned permanently; such an
   account cannot have a vote, so this restates rule 1 of section 1.2), and
2. at the snapshot its ROOT balance does not exceed the supply threshold of section 3.

Weights are a pure function of the state at the snapshot; they are not stored in the consensus state,
and the incremental vote balances an implementation keeps equal this function after every block.
Because each account's share for one validator is capped at 5 % of that account's own weight,
splitting ROOT across accounts never lets a holder give one validator more than 5 % of the
holder's weight.

## 3. The supply threshold

At each round's snapshot an account whose ROOT balance exceeds

```text
threshold = ⌊ S × voteWeight.supplyThresholdBasisPoints / 10,000 ⌋ = ⌊ S × 500 / 10,000 ⌋
```

carries no weight for the round, where `S = issued(ROOT) − burned(ROOT)` in the consensus supply
counters at the snapshot (`state.md`); units held in escrow still count in `S`. The threshold is
computed once per round in `u128` arithmetic with a 256-bit product. A balance exactly equal to the
threshold still counts. The account's vote stays recorded and counts again from the first snapshot at
which its balance no longer exceeds the threshold. At most 19 accounts can exceed the threshold.

## 4. Ranking and the snapshot

Seating. On a network by height, and on a network by slot that does not enforce finality (`config.md`,
`finality.rulesFrom` not set), the seated set is the top `activeValidators` by weight at every round
start. On a network that enforces finality the set seated by the genesis state is sequence 0 and the set
changes only through the finality-gated set change of `docs/finality.md` section 11, one seat per change
(`blocks.md`). There the seated validators are ranked by the ranking of every registered validator (weight
descending, address ascending, the resigned and the jailed included; `docs/finality.md` section 11) restricted to
the seated, so a resigned or jailed seated validator keeps a rank.

Under slot rounds the vote snapshot comes from the parent of the produced opener. A temporary
resignation for inactivity leaves votes in place and keeps the same voting restriction as a
voluntary temporary resignation. It excludes the account from the opener's eligibility check.
The active vote ranking can have fewer than 53 entries while every seat remains assigned.
Use the roster for membership and the active snapshot for the vote cutoff.

**Verifying a change of seats.** A finality proof uses the election cadence at its trusted
point. Let H be the scheduled height and A the first produced round opener at or above H.
Use `proof_params_at` with the trusted height and A from independently validated history.
Without A the verifier can use the old settings only through H−1. Once A is known the old
settings cover through A−1, including any finalizing or successor headers. A proof crossing
that boundary is refused as `proof_crosses_milestone` even when the target is below A.
To verify blocks after the change, start from an independently trusted point at or above A.
See [Finality, section 15](../finality.md) for the full proof rules.

**Rounds by height.** Each round covers `activeValidators` (53) consecutive heights.
Round 1 covers heights 1 through 53 and uses the state after genesis as its snapshot.
Later rounds use the state after the last block of the previous round. The following
rules apply to that snapshot.

1. Each validator's weight is computed as in section 2.
2. Validators whose status is not active (resigned temporarily or permanently) are not ranked.
3. The others are ranked from 1 by weight, highest first; equal weights are ordered by the validator
   account's address, lowest bytes first.
4. The first `activeValidators` are the round's seated validators. Ranks 1 to 10, 11 to 21, 22 to 32,
   33 to 43 and 44 to 53 give the five reward tiers of `economics.md`.
5. The forging order of the round is a shuffle of the seated validators (`blocks.md`).

A validator that resigns during a round finishes the round; the ranking reads the new status at the
next snapshot. A rank is the one set at the round's snapshot; it does not change inside the round.
Reverting the block that ends a round, and so takes the next round's snapshot, restores the previous round exactly.

## 5. Worked examples

**The minimum vote body** (20 entries, names `a` to `t`, 500 basis points each, 81 bytes):

```text
14
0161f401 0162f401 0163f401 0164f401 0165f401 0166f401 0167f401 0168f401 0169f401 016af401
016bf401 016cf401 016df401 016ef401 016ff401 0170f401 0171f401 0172f401 0173f401 0174f401
```

**A split with a remainder.** A balance of 100,000,001 base units over the 20-entry vote above: each
entry receives ⌊100,000,001 × 500 / 10,000⌋ = 5,000,000, which is 100,000,000 in all, and the one
leftover unit goes to the first entry (`a`): its share is 5,000,001, the others' 5,000,000.

**A split over 53 validators.** A vote with 36 entries of 189 basis points followed by 17 of 188 (sum
10,000) and a balance of 1,000,000,007. An entry of 189 basis points receives
⌊1,000,000,007 × 189 / 10,000⌋ = 18,900,000 (the quotient is 18,900,000.13), and one of 188 basis points
⌊1,000,000,007 × 188 / 10,000⌋ = 18,800,000 (18,800,000.13). The shares sum to 36 × 18,900,000 +
17 × 18,800,000 = 1,000,000,000, so 7 units are left over and go to entries 1 to 7:

| Quantity | Value |
|---|---:|
| share of an entry of 189 basis points, before the remainder | 18,900,000 |
| share of an entry of 188 basis points, before the remainder | 18,800,000 |
| sum of the shares | 1,000,000,000 |
| leftover units `r` | 7 |
| shares after the remainder: entries 1 to 7 | 18,900,001 |
| shares after the remainder: entries 8 to 36 | 18,900,000 |
| shares after the remainder: entries 37 to 53 | 18,800,000 |
| sum of the final shares | 1,000,000,007 |

**The threshold.** With `S` = 100,000,000,000,000,000,000,000,000 (10^26, the genesis supply),
`threshold` = 5,000,000,000,000,000,000,000,000 (5 × 10^24, 5,000,000 ROOT). An account with exactly
5,000,000,000,000,000,000,000,000 counts; one with 5,000,000,000,000,000,000,000,001 carries no
weight. With `S` = 99,999,999,999,999,999,999,999,999 the threshold is
4,999,999,999,999,999,999,999,999 (the product 49,999,999,999,999,999,999,999,999,500 divided by
10,000, rounded down).

## 6. Refusal codes of this file

Decoding: `count_out_of_range`, `bad_name`, `vote_share_range`, `not_increasing`, `vote_too_large`,
`vote_sum`. State: `validator_cannot_vote`, `no_vote_to_withdraw`, `vote_unchanged`,
`unknown_validator`, and, from the registration, `has_active_vote`.
