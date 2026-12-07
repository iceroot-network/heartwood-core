# Mutations of the escrow abstraction

Six variants of the specification's hash-lock rules. A checker run must reject each one: it must reach a
violation of the named assertion, with the unmutated model at the same bounds passing. A compilation error, a
deadlock or an unrelated failure of the baseline is not a kill.

| Mutation | What it changes | Assertion it must violate | Counterexample (Python search, one lock, 4 heights, 5 blocks) |
|---|---|---|---|
| `refund_by_height` | a refund is judged by the block's height, not by the parent's finalized height | `refundOnlyAfterExpiryFinal` (I3) | 2 events: a refund in a block at the expiry height whose parent's finalized height is 0 |
| `claim_by_height` | a claim is judged by the block's height, not by the parent's finalized height | `admissibleActionsAreIncludable` (I5): a claim the specification admits (the expiry is not final) is refused in a block above the expiry height | 2 events |
| `fin_including_self` | the finalized height includes the block itself (one more) | `refundOnlyAfterExpiryFinal` (I3) | 3 events: a refund when the parent's finalized height is one below the expiry |
| `claim_refused_in_pause` | claims are refused while user transactions are paused | `admissibleActionsAreIncludable` (I5) | 1 event: a claim in a block with the pause flag set |
| `lock_not_removed` | a claimed lock stays open | `lockEndsOnce` (I1), and `escrowTotalMatchesOpenEntries` (I6) | 2 events: a claim, then a second action on the same lock |
| `refund_by_any_account` | any account may refund | `refundBySender` (I7): the counterexample reaches a finalized expiry and accepts the refund of another account | 5 events: two blocks, two finalizations, then a refund by account B |

## Three more, Python only

| Mutation | What it changes | Assertion | Counterexample |
|---|---|---|---|
| `claim_credits_submitter` | a claim credits whoever submits it instead of the recipient | `I7_credited_account_is_not_the_specified_one` | 1 event |
| `refund_credits_recipient` | a refund credits the recipient instead of the sender | the same | 5 events (the expiry is final first) |
| `total_not_decreased` | the stored escrow total is not updated when a lock ends | `I6_escrow_total_differs_from_open_entries` | 1 event |

## How the assertions are named in the two tools

- `model.py` and `explore.py` name them `I1_lock_ended_twice_on_a_chain`, `I3_refund_before_expiry_final`,
  `I6_escrow_total_differs_from_open_entries`, `I7_refund_submitter_is_not_the_lock_sender` and
  `includable_action_refused`, and write each run under `runs/`.
- `escrow.qnt` names them `lockEndsOnce`, `refundOnlyAfterExpiryFinal`, `escrowTotalMatchesOpenEntries`,
  `refundBySender` and `admissibleActionsAreIncludable`, all part of `safety`.

`mutations/*.qnt` are written by `make_mutations.py` from `escrow.qnt`; `python3 -B make_mutations.py --check`
fails when a file is stale. Each file is the unmutated text with one predicate (two for `fin_including_self`)
replaced, and the first line says which.

## Which mutations the search does not distinguish

None of the nine is equivalent to the baseline within the bounds. The weaker mutations (`claim_by_height`,
`claim_refused_in_pause`) are visible only through the includability assertion, because they make the rules too
strict and no invalid block is ever built; a model that checked only the safety assertions on built blocks would
not see them.

`claim_by_height` is also killed at the expiry height itself (a claim in a block at height 2 with expiry 2 and the
expiry not final is refused), so its kill does not by itself show the case strictly above the expiry; that case is
the witness `claim_above_expiry_on_losing_branch` of the baseline. `fin_including_self` is a proxy for reading the
block's own header (see README, "What the abstraction leaves out").

## The progress mutants

Three of the six (`claim_by_height`, `claim_refused_in_pause`, `fin_including_self`) are also run against the
conditional progress of the module `escrowProgress`: each must violate `progressUnderFairness` and
`requestStaysEnabled`. That table is in README.md, "Conditional progress".
