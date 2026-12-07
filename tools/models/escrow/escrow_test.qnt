// Runs of escrow.qnt: the outcomes that must be reachable, so that no check passes vacuously, and one refusal.
// STATUS: the five runs of `escrow_test` and the three of `escrowProgress_test` pass under `quint test
// --backend=typescript --match` with their names (they are not named *Test, so a plain `quint test` would run none of
// them). Python's exhaustive search reaches each of the tree states.

module escrow_test {
  import escrow.* from "./escrow"

  action keep: bool = all { blocks' = blocks, finalized' = finalized, nextId' = nextId }

  // A pending valid claim, included after empty blocks while the parent's finalized height stays below the expiry.
  run pendingValidClaimIsIncluded = init
    .then(addBlock(0, NoAction, 0, false))
    .then(addBlock(1, NoAction, 0, false))
    .then(addBlock(2, Claim({ lock: 0, submitter: "C", secretOk: true }), 0, false))
    .then(all { assert(safety), keep })

  // A claim and a refund are both admitted during a pause.
  run claimAndRefundAreAdmittedInAPause = init
    .then(addBlock(0, Claim({ lock: 0, submitter: "A", secretOk: true }), 0, true))
    .then(all { assert(safety), keep })

  // The legal trace in which a pending valid claim is omitted, finality reaches the expiry, the claim becomes
  // invalid and the sender refunds. Neither weak nor strong fairness forbids it.
  run omittedClaimExpiresAndSenderRefunds = init
    .then(addBlock(0, NoAction, 0, false))
    .then(addBlock(1, NoAction, 0, false))
    .then(finalizeNext(1))
    .then(finalizeNext(2))
    .then(addBlock(2, Refund({ lock: 0, submitter: "A" }), 2, false))
    .then(all { assert(safety), keep })

  // The allowed outcome: a claim included above the expiry height on one branch while the expiry is not final
  // there, a refund on the other branch whose parent's finalized height has reached the expiry, and the refund's
  // branch finalized. The claim's block is lost, which is allowed. The claim is included while the fork is open and
  // the other branch then wins; the end state is the witness W4 (`claimAboveExpiryLostRefundFinal`).
  run claimAboveExpiryOnTheLosingBranch = init
    .then(addBlock(0, NoAction, 0, false))
    .then(addBlock(1, NoAction, 0, false))
    .then(addBlock(2, Claim({ lock: 0, submitter: "B", secretOk: true }), 0, false))
    .then(finalizeNext(1))
    .then(finalizeNext(2))
    .then(addBlock(2, Refund({ lock: 0, submitter: "A" }), 2, false))
    .then(finalizeNext(4))
    .then(all { assert(safety and claimAboveExpiryLostRefundFinal and not(noLostClaimWithFinalRefund)), keep })

  // A refund by an account that is not the lock's sender is refused, even after the expiry is final.
  run unauthorizedRefundIsRefused = init
    .then(addBlock(0, NoAction, 0, false))
    .then(addBlock(1, NoAction, 0, false))
    .then(finalizeNext(1))
    .then(finalizeNext(2))
    .then(addBlock(2, Refund({ lock: 0, submitter: "B" }), 2, false))
    .fail()
}

// Runs of the conditional-progress module of escrow.qnt (run with --main=escrowProgress_test): the two witnesses
// of section 7.6 as fixed traces, and the refusal that follows the expiry. The checker produces the same outcomes
// as counterexamples of noInclusionAfterPendingValid and noOmissionThenRefund (see README.md).

module escrowProgress_test {
  import escrowProgress.* from "./escrow"

  // A claim request by an account that is neither the sender nor the recipient, with the right secret.
  action initRequest: bool = all {
    req' = { submitter: "C", secretOk: true },
    height' = 0,
    finLen' = 0,
    nextFin' = 0,
    nextPaused' = false,
    ended' = "",
    pending' = true,
    included' = false,
    lastAct' = "init",
    seenPendingValid' = false
  }

  // W2: a pending valid request that stays enabled (through empty blocks, a finalization and a pause) until it is
  // included.
  run pendingValidClaimStaysEnabledUntilIncluded = initRequest
    .then(all { assert(pendingValid and canInclude), emptyBlock })
    .then(all { assert(pendingValid and canInclude), emptyBlock })
    .then(all { assert(pendingValid and canInclude), finalizeNext })
    .then(all { assert(pendingValid and canInclude), togglePause })
    .then(all { assert(pendingValid and canInclude and nextPaused), includeClaim })
    .then(all { assert(included and not(pending) and seenPendingValid and not(noInclusionAfterPendingValid)), stutter })

  // W3: a pending valid request omitted for a finite time; the finalized height reaches the expiry, the request
  // is no longer valid, and the sender refunds.
  run pendingValidClaimOmittedThenRefunded = initRequest
    .then(all { assert(pendingValid and canInclude), emptyBlock })
    .then(all { assert(pendingValid and canInclude), emptyBlock })
    .then(all { assert(pendingValid and canInclude), finalizeNext })
    .then(all { assert(pendingValid and canInclude), finalizeNext })
    .then(all { assert(pendingValid and canInclude), advanceFin(2) })
    .then(all { assert(pending and not(valid) and not(canInclude)), senderRefund })
    .then(all { assert(ended == "refund" and not(included) and seenPendingValid and not(noOmissionThenRefund)), stutter })

  // Once the finalized height that the next block reads has reached the expiry, the request cannot be included
  // (the prefix before includeClaim is the one that pendingValidClaimOmittedThenRefunded runs to completion).
  run claimRefusedOnceTheExpiryIsFinal = initRequest
    .then(emptyBlock)
    .then(emptyBlock)
    .then(finalizeNext)
    .then(finalizeNext)
    .then(advanceFin(2))
    .then(includeClaim)
    .fail()
}
