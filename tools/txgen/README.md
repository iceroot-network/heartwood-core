# heartwood-txgen

A test-only transaction generator for devnets. It acts as the devnet's accounts (their keys come
from the devnet's seed fixture, through the `wallets.json` that `heartwood devnet init` leaves in
`genesis/`) and makes the transactions of the IceRoot operations as a wallet makes them, with the
builders of `heartwood-crypto`, each priced at the fee floor of its witnesses and signed
deterministically, so the same seed gives the same bytes. DEVNET ONLY: every key is derived from a
published seed. Never part of a release.

```text
heartwood-txgen --dir DEVNET --node 127.0.0.11:27669 fund
heartwood-txgen --dir DEVNET --node 127.0.0.11:27669 --seed s1 traffic --rounds 3
heartwood-txgen --dir DEVNET --node 127.0.0.11:27669 negative
heartwood-txgen --dir DEVNET --offline --tip 1 --hex traffic     # print, post nothing
```

- `fund` pays the wallets of the seed's cast (two thousand ROOT each) from the first genesis
  account, in one transaction.
- `traffic` sends every operation a transaction can carry after genesis, in stages that are posted
  whole and confirmed before the next: the first transactions of all accounts, what needs them
  confirmed, then `--rounds` rounds of transfers, burns and votes. A seed is used once: the cast's
  accounts start at nonce 0, and a second run is refused up front.
- `negative` sends transactions that are well formed, correctly signed and refused by the rules (a
  transfer above the balance, a nonce out of order, a name that is taken, a burn below the minimum,
  a fee under the floor) and compares the node's refusal code with the one each expects. It sends
  nothing altered, and changes no state, so it can be sent again at any time.
- The stages of the live runs (`burn-edge`, `votes-edge`, `names-edge`, `registration-edge`,
  `wide`, `weight --phase above|below`, `offline-vote`) act as the cast of a seed that `fund` has
  paid, except `offline-vote`, which pays its own voter and candidate from the first genesis
  account. Each prints one line per transaction posted and, for a transaction a rule or the pool's
  policy turns away, one line with the refusal it expected and the one the node gave; the exit
  code is 0 only when every refusal was the one expected. Every refused transaction is a valid,
  correctly signed transaction that breaks one rule (a burn under the minimum, an identical vote).
  In `offline-vote`, the candidate is registered and waiting for a seat. The first vote includes
  that candidate and the second switches to attested seat holders. Both confirm, with successive
  nonces. The online requirement applies only to seated validators.
- The stages of the finality drills for the seatless validators (a development network only; each is
  refused on any other network):
  - `seatless-keys --to-node N` (offline; run before the forgers start) derives two validators'
    consensus keys from the seed and appends them to `node<N>/config/validators.json`, so that the
    forger of that node holds them when they register. A second call changes nothing. It prints the
    names and accounts, never a seed.
  - `seatless-register` pays the two validators' accounts from the first genesis account and has each
    register. Confirmed.
  - `seatless-vote` pays a voter and has it vote for the second seatless validator and the first
    genesis validators, with a balance that makes the second one's share outweigh the lowest seated
    validator's vote weight (read from `/round/validators`; 0 on a fresh chain). Confirmed.
- The stages that post the kinds of the pause list (a development network only), for a drill that pauses
  the chain: the pause refuses every kind of transaction but evidence, validator registration,
  resignation and revoke, validator key update and the hash time-locked claims and refunds, so what
  must be paid is paid before it.
  - `pause-prepare` (round 1) pays two validator candidates of the seed's cast, registers the second
    (the genesis seats exactly 53 validators, and a resignation that leaves fewer is refused as
    `too_few_validators`) and then has the first genesis validator resign temporarily; each step is
    confirmed before the next.
  - `pause-validator-update`, `pause-validator-register` and `pause-validator-resign` post one
    transaction of their kind each (the node key of the validator `pause-prepare` registered, the first paid
    candidate's registration, the second genesis validator's resignation). Confirmed.
  - `pause-validator-revoke` posts the revoke of the validator that resigned in `pause-prepare`.
    The revoke delay is far longer than a run, so the rules refuse it as `revoke_too_early`; a
    refusal by that code, not by `paused`, is what shows the pause admitted the kind (exit code 0
    when the node's refusal is that code).
- The node's API is `docs/spec/api.md`: `POST /api/account/details` for the nonce and the tip,
  `POST /api/transaction/submit` for the transactions as bytes.

## The stage runs of the asset release

The recipes of the stage runs (`tools/difftest/recipes/ac-stage`) call these. Each stage reads the nonce of
the accounts that act from the node (offline it assumes 0), builds with the production builders, signs with
the cast's own keys and prints `fact<TAB>kind<TAB>label<TAB>value` lines for what a later step needs.

- `asset-cancel` runs only when named, after `asset-exit`, and is not in the default asset stage list: the
  second asset's holder proposes its authority to the first proposed account (`AUTHORITY_PROPOSE`) and cancels
  its own proposal (`AUTHORITY_CANCEL`), both confirmed; the proposed account's `AUTHORITY_ACCEPT` after the
  cancel is refused as `not_pending_holder`. Its nonces follow from the stages before it.
- Ladder (`txgen-ladder-mix`): one created token through every operation. `ladder-give` (the asset cast's
  creator gives the lock cast's poster 1,000 units; `--lock-seed` names the lock cast's seed when it is not
  `--seed`), then the lock stages with `--asset` the token (`htlc-lock`, `htlc-claim`), `ladder-timelock`
  (one entry of the token to the third party, unlocking six slots after `--slot`; claimed by `lock-claim
  --asset`), `ladder-swap` (the poster's offer, taken by the third party) and `ladder-exit` (an exit with a
  memo, and the refused exit of ROOT). The amounts add up to the 1,000 given. Two stages act on the token in
  a run that has no swap and no hash lock, after `ladder-timelock`: `ladder-revoke --lock ID` (the poster
  claims the open entry before its slot, refunds it (only where the hash-lock release is in force), and
  transfers, burns and exits 1,000 units of which it holds 800; the third party updates the token's metadata and proposes its authority without holding it: each
  refused; then the authority updates the metadata and proposes the third party, and the poster burns 500:
  confirmed) and `ladder-claimed-exit` (the third party exits the 200 claimed units with a memo).
- Three cases of the sender of the lock cast, valid transfers only (`--slot` as `lock-create`): `lock-equal`
  (two transfers of three equal entries, the second with the first's body at the next nonce: six ids),
  `lock-fee` (a 256-entry transfer paying the floor of 1 entry, of 255 entries and one unit under its own,
  each refused as `fee_too_low`, then paying its floor, confirmed; the three floors are told) and
  `lock-spam` (32 one-entry transfers at the floor; tells the bytes of a transaction and the fee floor of an
  entry).
- First generation (`txgen-gen1`), on a chain of the distribution profile (no `wallets.json`; `--keys` is the
  ceremony's keys directory): `gen1-team-vote` (the Team account votes with 20 entries), `gen1-team-lock
  --schedule FILE` (the 16 tranches of `heartwood genesis team-lock build`, one time-locked transfer each, signed
  by members 0 and 1), `gen1-flagship` (a plain account converted to 2-of-3 creates an asset with a fixed
  supply, a metadata pointer and a list, hands its authority to a second 2-of-3 account, vests, distributes,
  hash-locks and exits, under a neutral name; paid by `--funding-pool`, `reserve` unless told otherwise, so
  that the Team account's balance moves only by its own fees).
- Soak (`txgen-soak-mix`): `soak-setup` pays the cast, makes and gives the asset and puts every key on chain;
  `soak-mix --blocks N --per-block 24` posts, once a block, a batch of the full mix (ROOT transfers and burns,
  votes, asset transfers, burns and metadata updates, time-locked transfers and claims, hash locks and claims,
  swaps), prints one line a block and a `soak-summary`, and ends 0 when the accepted transactions averaged 20 a
  block or more. Votes start when the node shows the validators they name online.
- Ramp (`ramp`), after `soak-setup`: the soak's cast offers valid, signed transactions at a rate that rises by
  steps (`--start-rate 4 --step 4` transactions a second, or `--factor 1.5`; `--step-blocks 20` blocks a step,
  `--steps`, `--max-rate`; `--mix soak` the full mix, `--mix transfer` ROOT transfers only) until it stops, and
  prints the one reason it stopped on the line `ramp-stop`: `chain-ceiling` (the last `--pinned-blocks` blocks took
  all they take while the pool grew: the chain's own limit, read from `/network/configuration`, or, said so,
  a count below it), `pool-full`, `rate-limited` (more than `--max-limited` answers of 429 in a step; the ramp
  does not wait a 429 out, it counts it), `submit-error`, `rss-cap` and `disk-cap` (`--rss-cap-mb`,
  `--disk-cap-mb`, `--disk-floor-gb` with `--disk-path`, over the processes of `--watch FILE`, the memory
  sampler's `name<TAB>pid[<TAB>store]` file), `node-exited`, `chain-stalled` (no block in `--stall-slots` slots),
  `diverged` (the blocks of `--peer-node` APIs differ), `wall-cap` (`--wall-cap-s`), `manual` (`--stop-file`
  exists), and `steps-done` for a ramp that finished every step (the one reason that is not a stop for a
  failure). Each step prints a `ramp-step` line (offered, admitted and included transactions and bytes a second,
  the pool, refusals by code, 429s, submission latency p50 and p99, drift of the block times); after the stop the
  load is off and for `--recover-blocks` blocks it checks that every process runs, the nodes agree, the pool drains
  and the heights advance (`ramp-recovery`). `--json FILE` writes the outcome for `tools/retest/lib/ramp.py`,
  which joins it with `tools/retest/lib/sampler.py`'s file into the headroom at each step. The exit code is 0
  when the node recovered, 1 when it did not; `--offline --tip 1` prints the plan of the steps and posts nothing.
  `--mix root` is the ROOT-only cycle (six transfers, three multipayments, one burn) from the senders of
  `load-setup`; `--senders N` (12 to 1,024, default 12) spreads it over N senders, place n belonging to sender n % N,
  and `load-setup --senders N` pays the same N (ROOT only, transfers of up to 256 recipients, at most 40 transactions
  to a confirmed phase, so one phase up to 1,024 senders). Each sender is paid 20,000 ROOT; the ramp refuses to
  start when twice the busiest sender's share of the planned offer, at 1.1 ROOT a transaction, is above the pay
  (`ramp-budget` prints the figures). `--hold-at-ceiling`: when the chain-ceiling rule fires the ramp prints one
  `ramp-ceiling` line (step, block counts, pool) and keeps posting through the remaining steps; `pool_full` and
  `sender_pool_limit` answers are counted in each `ramp-step` line (`excess`, with `pool-end` and `pool-max`, the
  largest pool of the step) and neither stop the ramp nor count toward `--max-refused-percent`; any other refusal
  kind still does, and the summary line then carries `ceiling-step`.
  The ramp reads the API only (`/network/status`, `/network/configuration`, `/block`, `/mempool`) and kills
  nothing. On a stock devnet the ceiling is 150 transactions every 8 s, 18.75 a second; a second, clearly
  named run on a devnet whose entry settings raise `block.maxTransactions` finds the node's own limit.
  `--node` may be repeated (or listed, `--node a,b,c`) for `ramp` only: each sending account is then assigned one
  relay for the whole ramp (its number in the cast modulo the relay count, so the same account always posts to the
  same relay and its nonces reach one pool in order, never a later nonce before the earlier one), and the senders
  share the relays between them, so that each relay sees a share of the load and no relay's rate limit
  (`plugins.rateLimit`, 300 a minute for a client address by default) has to be raised. The shares are as even as the
  number of senders allows. The first node is the one the accounts and the chain are read from. With several nodes
  `ramp-relay` lines, one per relay (submissions, transactions of its senders, admitted, refused, not admitted,
  429s, errors and the last error), are printed before `ramp-summary`, and `--json` has a `relays` list; a relay that fails three submissions in a row ends the
  ramp as `submit-error` naming it. With one node nothing changes.
  With `--mix soak` the mix waits for the blocks that hold what a transaction depends on: a time lock unlocks
  past the last slot of a round (the forger leaves out a time-locked transfer that unlocks inside it, and the
  pool evicts it; a round has as many slots as the genesis seats validators), a claim is offered only for a lock
  whose block the ramp has read, locks no block ever held are dropped after 30 blocks, and the claims of a batch
  are built after its other transactions. The `soak-mix` command is unchanged.
- `memory-sampler` (a second program of this package): `memory-sampler --pids FILE --out FILE --node ADDR
  --network NAME --address ADDRESS` writes, for each new tip, the resident memory of each recorded process
  tree and the disk of its store as a tab-separated file; `--once --height H` takes one sample.
