# Economics

ROOT's supply starts at 100,000,000 ROOT (10^26 base units) in the genesis block and changes only
through block rewards, which add to it, and burns, which remove from it. This file gives the reward
rule, the donations, the fee burn, the producer's payout, the economic-results hash that every
header carries, the supply counters and the conservation rule. The vote threshold that reads the
supply is in `votes.md` (sections 2 to 4).

ROOT has 18 decimals: 1 ROOT is 10^18 base units. Every amount is an unsigned 128-bit integer in
base units. Sums are computed in checked arithmetic and an overflow is `amount_overflow`, never a
wrap. A product of an amount and a basis-point value is computed with a widening multiplication to
256 bits before the division, so no accepted value can overflow it.

## Rewards

Each produced block pays a newly issued reward to the producing validator's account. The amount
depends on the producer's rank among the seated validators in the snapshot taken at the start of
the round (`blocks.md`, Round start), except that a validator's second and later blocks in one
round pay the secondary reward.

| Seated rank | Reward (ROOT) | Base units |
|---|---|---:|
| 1 to 10 | 1.8 | 1,800,000,000,000,000,000 |
| 11 to 21 | 1.9 | 1,900,000,000,000,000,000 |
| 22 to 32 | 2.0 | 2,000,000,000,000,000,000 |
| 33 to 43 | 2.1 | 2,100,000,000,000,000,000 |
| 44 to 53 | 2.2 | 2,200,000,000,000,000,000 |

The milestone key `reward.tiers` holds these five amounts (decimal strings), and the rank ranges are
fixed: 10 + 11 + 11 + 11 + 10 seats. `reward.secondary` is 1.8 ROOT, the lowest tier. The rule for a
block above height 1 with producer `p` in round `r`:

```text
reward(block) = reward.secondary           if p has already produced a block in round r
              = reward.tiers[tier(rank(p))] otherwise
```

`rank(p)` is the producer's rank in the round's snapshot. The producer has already produced a block
in the round when an earlier block of that round has the same `producer`; the genesis block belongs
to nobody and counts for no one. `activeValidators` is at most 53, so every
seated rank has a tier, and a producer that is not seated is refused before the reward is judged
(`wrong_producer`, `blocks.md`). A header whose `reward` differs from the rule is `bad_reward`.

A missed slot pays nothing, and a validator without a seat earns no block reward. A full round of 53
blocks by 53 distinct producers pays 106,000,000,000,000,000,000 base units, 106 ROOT, which is a mean of exactly
2 ROOT per block. At full production (every slot filled) the chain produces 10,800 blocks and issues
21,600 ROOT a day.

The secondary reward exists only while rounds are counted in blocks by height, which is when a slot
can be missed and the round wrap onto an earlier producer; it is removed when rounds are counted in
slots (`blocks.md`, Rounds and the forging order, and `docs/finality.md` section 3.2), when it can no longer be reached.

## Donations

The milestone key `donations` is a list of `(address, basis_points)`, in strictly ascending bytewise
order of the 32-byte address, with no repeated address and the basis points adding up to at most
10,000; the loader refuses anything else (`config.md`). Each block pays each recipient

```text
donation(recipient) = ⌊ reward × basis_points / 10,000 ⌋
```

out of the block's `reward`, the secondary reward included. Fees are never subject to donations.
With 500 basis points per recipient the shares of every reward amount above are whole base units, so
the rounding removes nothing; with other values the remainder stays with the producer. Every list
entry is paid and hashed in the economic-results hash, an amount of zero included.

The list is meant for two recipients, the Development Fund and the Ecosystem Fund, at 500 basis points
each: 5% of each block reward goes to each fund. This is protocol-level funding. It is issued with the
block and is no part of the genesis distribution. The node, its milestones and its API call these
payments `donations`.

## Fee burn and the producer's payout

Every fee, surcharges included, is paid in ROOT. For each transaction the burned part is

```text
burned(tx) = ⌊ fee × feeBasisPoints / 10,000 ⌋            feeBasisPoints = 9,000 (90 %)
```

and the rest goes to the producer. The burned part is derived by every node from the fee; it is not
a signed field. For a block:

```text
burned_fees   = Σ over the block's transactions of burned(tx)          (each term floored on its own)
forger_payout = reward − Σ donations + total_fee − burned_fees
```

On a network that enforces finality (`config.md`, `finality.rulesFrom`), a block whose producer's rewards are
withheld (`docs/finality.md` section 9.3) keeps its `reward` in the header and pays its donations from it as any
block does; the producer's share of the reward is burned instead of credited:

```text
withheld      = reward − Σ donations                 (a withheld block; 0 for every other block)
forger_payout = reward − Σ donations − withheld + total_fee − burned_fees = total_fee − burned_fees
```

The fees of a withheld block are paid to its producer as for any block: only the reward is withheld.

`total_fee` in the header is the sum of the transactions' fees. The producer's account is credited
`forger_payout` and each recipient its donation at the end of the block, after the block's
transactions; the final balances do not depend on the order of those credits. A credit to a
validator account adds nothing to any validator's vote weight (`state.md`).

## The economic-results hash

Each header carries one hash over the burned-fee total, each donation payout and the producer's
payout:

```text
economics_hash = TH("heartwood/economics/v1",
      u128 burned_fees
    ‖ u8 d ‖ d × ([32] address ‖ u128 amount)        the donation payouts, in ascending bytewise order of address
    ‖ [32] producer                                   the validator account credited
    ‖ u128 forger_payout )
```

The preimage is 16 + 1 + 48 × d + 32 + 16 bytes. The order of the donations is fixed here and not by
any file: they are hashed in ascending order of their addresses, whatever order a reader holds them
in. `d` is the number of entries of the `donations` list (0 to 255). A node that computes another
value rejects the block (`bad_economics`). A withheld block hashes the same
fields: its `forger_payout` is the smaller value above. The withheld amount is not a field of the hash; it is the
difference the hash's own fields and the header's `reward` determine. The genesis block uses `burned_fees` 0, `d` = 0, a zero
producer and a zero payout:

```example economics_hash_genesis
economics_hash = 16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06
```

### Example: one block

A producer of seated rank 12, first block of its round: `reward` = 1,900,000,000,000,000,000 (1.9 ROOT). Two
donation recipients, `0d0d…0d` and `0e0e…0e`, 500 basis points each, receive
95,000,000,000,000,000 (0.095 ROOT) each. The block has two transactions whose fees are both 1,000,001, so
`total_fee` = 2,000,002. Each fee burns ⌊1,000,001 × 9,000 / 10,000⌋ = 900,000, so
`burned_fees` = 1,800,000; flooring the total instead would give 1,800,001, which is
not the rule. The producer is `4242…42`.

```example economics_hash
reward = 1900000000000000000
donation_each = 95000000000000000
total_fee = 2000002
burned_fees = 1800000
burned_fees_if_floored_on_the_total = 1800001
forger_payout = 1710000000000200002
preimage_length = 161
preimage_hex = 40771b00000000000000000000000000020d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0080a925ff81510100000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0080a925ff81510100000000000000004242424242424242424242424242424242424242424242424242424242424242420deea5f023bb170000000000000000
economics_hash = 66de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902
donations_given_in_other_order = same hash
```

The preimage reads: `burned_fees` as 16 bytes (`40771b00…`), `d` = `02`, the two donations in
ascending address order (`0d…0d` then `0e…0e`, each followed by its 16-byte amount), the producer, and
the 16-byte payout. Handing the donations in the other order gives the same hash.

### Example: a second block in the same round

The same producer forges again in round 2; the reward is `reward.secondary`, 1,800,000,000,000,000,000.
Each donation is 90,000,000,000,000,000; one transaction with fee 1,000,001 burns 900,000, and

```example economics_hash_secondary
reward = 1800000000000000000
donation_each = 90000000000000000
total_fee = 1000001
burned_fees = 900000
forger_payout = 1620000000000100001
economics_hash = ddaf558ebad3fe3be0cb5c8c0cb28ffe3d0e211632b2126ad4830eb6290bac13
```

for the same donation recipients and the producer `4242…42`.

## Supply counters

For every asset the state keeps four counters, and for ROOT three more:

| Counter | Meaning |
|---|---|
| `issued` | Units that exist because of issuance. ROOT: the genesis issuance and each block's full `reward` |
| `burned` | Units destroyed. ROOT: each block's `burned_fees`, each withheld share and every ROOT `BURN` amount |
| `migrated_out` | Units that left for another chain by an exit; 0 for ROOT, which never exits; raised only by asset operations (where the asset layer is in force) |
| `hosted` | Units held on this chain now: the sum of all balances plus the units in open locks (open locks exist only where the asset layer is in force) |
| `block_rewards` (ROOT) | The sum of all blocks' `reward`; a part of `issued` |
| `burned_fees` (ROOT) | The sum of all blocks' `burned_fees`; a part of `burned` |
| `donations` (ROOT) | The sum of all donation payouts; a part of `block_rewards` |

Only ROOT exists when the network starts, so `migrated_out` is 0 and no lock is open; they stay so on a network where no feature of the asset layer is in force. The
three subtotals are informational: no rule reads them.

- `issued(ROOT)` increases by the genesis issuance at height 1 and by each block's full `reward`,
  donations included, since they are paid out of the reward. On a network that enforces finality, a withheld block's `reward`
  is added to `issued` like any other, its donations are paid out of it, and its `withheld` share is added to `burned` and
  credited to nobody.
- `burned(ROOT)` increases by each block's `burned_fees`, by each withheld share and by every ROOT `BURN` amount.
- Donation payouts change neither counter: they move part of the reward to the recipients.
- `hosted` is accumulated from the credits and debits of every block, independently of the other
  counters, so that the conservation rule checks two separate accountings against each other.

**Conservation.** After every block, for every asset,

```text
hosted = issued − burned − migrated_out
```

that is, the sum of all balances plus the open locks equals that difference. A node that finds a
violation stops, naming the asset and the height (`conservation_violation`). The check is a rule of
the node, not a property of block bytes.

**Supply.** `S = issued(ROOT) − burned(ROOT)` is the supply that the vote threshold reads
(`votes.md`, sections 2 to 4). Units in locks still count in `S`.

### Example: the counters over one block

After the genesis block of the development network the counters are `issued` = 10^26, `burned` = 0
and `hosted` = 10^26. Then a block like the one above (reward 1.9 ROOT, two transactions with the
fees above) that has a third transaction, a `BURN` of 0.02 ROOT (20,000,000,000,000,000 base units,
fee 0), changes them as follows. `hosted` is 10^26 less the fees paid (2,000,002), plus the
producer's payout, plus the donations (190,000,000,000,000,000), less the burned amount; the last
line shows that it equals `issued − burned`:

```example supply_counters
after_genesis_issued = 100000000000000000000000000
after_genesis_burned = 0
after_genesis_hosted = 100000000000000000000000000
block_reward = 1900000000000000000
block_burn_amount = 20000000000000000
issued = 100000001900000000000000000
burned = 20000000001800000
hosted = 100000001879999999998200000
issued_minus_burned = 100000001879999999998200000
```

## Refusals of this file

| Code | When |
|---|---|
| `bad_reward` | The header's `reward` is not the value of the reward rule |
| `bad_economics` | The header's `economics_hash` is not the hash recomputed from the block |
| `amount_overflow` | A sum of amounts or fees does not fit 128 bits |
| `conservation_violation` | After a block, `hosted` differs from `issued − burned − migrated_out` (a guard) |
