// BOUND h8_b8_two_l1: escrow.qnt with its bound constants replaced and at most two branches (see make_bounds.py
// and README.md).
// Hash-locked escrow, finality and forks: the abstraction of docs/spec/assets.md, section 11, in Quint.
//
// STATUS: parsed, type-checked, simulated and model-checked with Quint 0.33.1 and Apalache 0.61.0 (see README.md,
// "Status of the tools", and runs/quint-*.json, runs/quint-second-set/). `safety` holds at 4 heights, 5 blocks, 9 steps
// and on bounds/h8_l1.qnt and bounds/h8_l2.qnt (MAX_HEIGHT 8, 5 blocks, 10 steps), with one and with two locks. A
// chain holds at most MAX_BLOCKS blocks, so the reachable heights of those two files are at most 5, not 8. On
// bounds/h8_b8_two_l1.qnt (8 heights, 8 blocks, at most two branches, one lock) the 16-step run timed out at 90
// minutes after every state of up to 7 steps was checked with no violation: not a result at that bound. Every
// mutation in mutations/ violates its mapped assertion. The conditional progress of the module escrowProgress at the end of this file holds
// under weak fairness in Apalache's temporal mode at 22 steps; its witnesses W2 to W4 are reached. What that result
// covers and the PROVISIONAL modelling choices are in README.md, "Conditional progress".
//
// A tree of blocks. Block ids start at 1; the genesis has id 0 and is not stored. Every block carries at most
// one action on one of the locks, which are open at the genesis. `finalized` is a path of block ids from the
// genesis; a block is alive when its chain agrees with `finalized` on their common length. Each block records
// `fin`, the finalized height computed over the chain up to and including its parent (never its own header),
// and the pause flag of its round.
//
// MUTATION-POINT markers name the predicates that mutations/*.qnt replace (see make_mutations.py).

module escrow {
  type Action =
    | NoAction
    | Claim({ lock: int, submitter: str, secretOk: bool })
    | Refund({ lock: int, submitter: str })

  type Block = {
    id: int,
    chain: List[int],
    height: int,
    act: Action,
    fin: int,
    paused: bool
  }

  type Lock = { sender: str, recipient: str, expiry: int }

  pure val LOCKS: List[Lock] = [{ sender: "A", recipient: "B", expiry: 2 }]
  pure val ACCOUNTS: Set[str] = Set("A", "B", "C")
  pure val MAX_HEIGHT: int = 8
  pure val MAX_BLOCKS: int = 8

  var blocks: int -> Block
  var finalized: List[int]
  var nextId: int

  pure def min2(a: int, b: int): int = if (a < b) a else b

  pure def lockOf(a: Action): int = match a {
    | NoAction => -1
    | Claim(c) => c.lock
    | Refund(r) => r.lock
  }

  def chainOf(parent: int): List[int] = if (parent == 0) List() else blocks.get(parent).chain
  def heightOf(parent: int): int = if (parent == 0) 0 else blocks.get(parent).height
  def finOf(parent: int): int = if (parent == 0) 0 else blocks.get(parent).fin

  // A chain is alive when it agrees with the finalized path on their common length.
  def consistent(chain: List[int]): bool = {
    val n = min2(chain.length(), finalized.length())
    chain.slice(0, n) == finalized.slice(0, n)
  }

  pure def isRefund(a: Action): bool = match a {
    | Refund(_) => true
    | _ => false
  }

  // The actions on `lock` along `chain`.
  def endings(chain: List[int], lock: int): List[int] =
    chain.select(i => lockOf(blocks.get(i).act) == lock)

  // MUTATION-POINT lockOpen
  def lockOpen(chain: List[int], lock: int): bool = endings(chain, lock).length() == 0

  // The rules of the specification. MUTATION-POINT claimValid, refundValid
  pure def claimValid(open: bool, secretOk: bool, expiry: int, fin: int, paused: bool, height: int): bool =
    open and secretOk and fin < expiry

  pure def refundValid(open: bool, submitter: str, sender: str, expiry: int, fin: int, height: int): bool =
    open and submitter == sender and fin >= expiry

  // The specification's reading, unmutated, used to state that no admissible action is refused.
  pure def specClaimValid(open: bool, secretOk: bool, expiry: int, fin: int): bool =
    open and secretOk and fin < expiry

  pure def specRefundValid(open: bool, submitter: str, sender: str, expiry: int, fin: int): bool =
    open and submitter == sender and fin >= expiry

  def actionValid(chain: List[int], a: Action, fin: int, paused: bool, height: int): bool = match a {
    | NoAction => true
    | Claim(c) => claimValid(lockOpen(chain, c.lock), c.secretOk, LOCKS.nth(c.lock).expiry, fin, paused, height)
    | Refund(r) => refundValid(lockOpen(chain, r.lock), r.submitter, LOCKS.nth(r.lock).sender, LOCKS.nth(r.lock).expiry, fin, height)
  }

  def actionSpecValid(chain: List[int], a: Action, fin: int): bool = match a {
    | NoAction => true
    | Claim(c) => specClaimValid(endings(chain, c.lock).length() == 0, c.secretOk, LOCKS.nth(c.lock).expiry, fin)
    | Refund(r) => specRefundValid(endings(chain, r.lock).length() == 0, r.submitter, LOCKS.nth(r.lock).sender, LOCKS.nth(r.lock).expiry, fin)
  }

  pure val LOCK_IDS: Set[int] = LOCKS.indices()

  // Every action on every lock; a claim with the wrong secret is tried by the lock's recipient only.
  pure val allActions: Set[Action] =
    Set(NoAction)
      .union(LOCK_IDS.map(l => ACCOUNTS.map(s => Refund({ lock: l, submitter: s }))).flatten())
      .union(LOCK_IDS.map(l => ACCOUNTS.map(s => Claim({ lock: l, submitter: s, secretOk: true }))).flatten())
      .union(LOCK_IDS.map(l => Set(Claim({ lock: l, submitter: LOCKS.nth(l).recipient, secretOk: false }))).flatten())

  action init: bool = all {
    blocks' = Map(),
    finalized' = List(),
    nextId' = 1
  }

  action addBlock(parent: int, a: Action, fin: int, paused: bool): bool = all {
    parent == 0 or blocks.keys().contains(parent),
    consistent(chainOf(parent)),
    heightOf(parent) < MAX_HEIGHT,
    blocks.keys().size() < MAX_BLOCKS,
    or {
      blocks.keys().size() == 0,
      blocks.keys().exists(b => blocks.get(b).height == blocks.keys().size()),
      parent != 0 and blocks.keys().forall(c => blocks.get(c).height != heightOf(parent) + 1
        or blocks.get(c).chain.nth(heightOf(parent) - 1) != parent)
    },
    fin >= finOf(parent),
    fin <= min2(finalized.length(), heightOf(parent)),
    actionValid(chainOf(parent), a, fin, paused, heightOf(parent) + 1),
    blocks' = blocks.put(nextId, {
      id: nextId,
      chain: chainOf(parent).append(nextId),
      height: heightOf(parent) + 1,
      act: a,
      fin: fin,
      paused: paused
    }),
    nextId' = nextId + 1,
    finalized' = finalized
  }

  // Finalize a child of the tip of the finalized path.
  action finalizeNext(child: int): bool = all {
    blocks.keys().contains(child),
    blocks.get(child).chain.slice(0, blocks.get(child).chain.length() - 1) == finalized,
    finalized' = finalized.append(child),
    blocks' = blocks,
    nextId' = nextId
  }

  action step: bool = any {
    all {
      nondet parent = blocks.keys().union(Set(0)).oneOf()
      nondet a = allActions.oneOf()
      nondet fin = 0.to(MAX_HEIGHT).oneOf()
      nondet paused = Set(true, false).oneOf()
      addBlock(parent, a, fin, paused)
    },
    all {
      nondet child = blocks.keys().oneOf()
      finalizeNext(child)
    }
  }

  // ---- invariants -------------------------------------------------------------------------------------

  // I1 on every chain a lock ends at most once, and on the finalized path too.
  val lockEndsOnce: bool = blocks.keys().forall(id =>
    LOCKS.indices().forall(l => endings(blocks.get(id).chain, l).length() <= 1))

  // I3 a refund appears only in a block whose parent's finalized height reaches the expiry.
  val refundOnlyAfterExpiryFinal: bool = blocks.keys().forall(id =>
    match blocks.get(id).act {
      | Refund(r) => blocks.get(id).fin >= LOCKS.nth(r.lock).expiry
      | _ => true
    })

  // I4 a claim appears only in a block whose parent's finalized height is below the expiry.
  val claimOnlyBeforeExpiryFinal: bool = blocks.keys().forall(id =>
    match blocks.get(id).act {
      | Claim(c) => blocks.get(id).fin < LOCKS.nth(c.lock).expiry
      | _ => true
    })

  // I7 every refund is submitted by its lock's sender (and so credits that sender); every claim credits the
  // recipient named in the lock, whoever submits it (the credit is not a field of the block: it is a function
  // of the lock, which is what the handlers implement).
  val refundBySender: bool = blocks.keys().forall(id =>
    match blocks.get(id).act {
      | Refund(r) => r.submitter == LOCKS.nth(r.lock).sender
      | _ => true
    })

  // I6 the escrow total (one unit per lock, one less per ending action) equals the number of open locks.
  val escrowTotalMatchesOpenEntries: bool = blocks.keys().forall(id => {
    val chain = blocks.get(id).chain
    val tracked = LOCKS.length() - chain.select(i => lockOf(blocks.get(i).act) >= 0).length()
    val openCount = LOCKS.indices().filter(l => lockOpen(chain, l)).size()
    tracked == openCount
  })

  // I5 no action that the specification admits is refused, wherever its parent is alive (this is also the
  // statement that claims and refunds stay includable during the pause).
  val admissibleActionsAreIncludable: bool =
    blocks.keys().union(Set(0)).forall(parent =>
      not(consistent(chainOf(parent))) or
      allActions.forall(a =>
        0.to(MAX_HEIGHT).forall(fin =>
          Set(true, false).forall(paused =>
            (fin >= finOf(parent) and fin <= min2(finalized.length(), heightOf(parent)) and actionSpecValid(chainOf(parent), a, fin))
              implies actionValid(chainOf(parent), a, fin, paused, heightOf(parent) + 1)))))

  // I8 once the expiry is final, a claim at or below the expiry height that lies on an alive chain is final.
  val safeDeadline: bool = blocks.keys().forall(id =>
    match blocks.get(id).act {
      | Claim(c) =>
        (consistent(blocks.get(id).chain) and finalized.length() >= LOCKS.nth(c.lock).expiry
          and blocks.get(id).height <= LOCKS.nth(c.lock).expiry)
          implies finalized.indices().exists(i => finalized.nth(i) == id)
      | _ => true
    })

  val safety: bool = lockEndsOnce and refundOnlyAfterExpiryFinal and claimOnlyBeforeExpiryFinal and refundBySender
    and escrowTotalMatchesOpenEntries and admissibleActionsAreIncludable and safeDeadline

  // ---- witness of the allowed fork outcome -------------------------------------------------------------
  //
  // W4 a claim included above the expiry height on a branch that is lost, and a refund of the same lock on the
  // finalized path. Allowed: inclusion is not finality. `noLostClaimWithFinalRefund` is not part of `safety`; a
  // checker run against it must report it violated, and the counterexample is the witness trace.
  pure def claimLock(a: Action): int = match a {
    | Claim(c) => c.lock
    | _ => -1
  }

  pure def refundLock(a: Action): int = match a {
    | Refund(r) => r.lock
    | _ => -1
  }

  val claimAboveExpiryLostRefundFinal: bool = blocks.keys().exists(c => blocks.keys().exists(r => {
    val l = claimLock(blocks.get(c).act)
    if (l < 0) false else and {
      refundLock(blocks.get(r).act) == l,
      blocks.get(c).height > LOCKS.nth(l).expiry,
      not(consistent(blocks.get(c).chain)),
      finalized.indices().exists(i => finalized.nth(i) == r)
    }
  }))

  val noLostClaimWithFinalRefund: bool = not(claimAboveExpiryLostRefundFinal)
}

// ---- conditional progress --------------------------------------------------------------------------------
//
// On a fixed branch, for one claim request R on lock 0 (any submitter, the right or a wrong secret, chosen at the
// start): `pending` holds while R waits to be included, `valid` while every precondition of the claim that the
// abstraction keeps holds in the next block's context (the lock is open on the branch, the secret matches, the
// parent's finalized height as the next block reads it is below the expiry; the specification's reading,
// `specClaimValid`), and `included` latches once a block of the branch carries R. The next block's context (its
// parent's finalized height and the pause flag of its round) is part of the state. IncludeClaim adds a block that
// carries R; it is enabled exactly when `canInclude` holds, which judges R by the handler's rule (`claimValid`, the
// predicate that the mutations replace) in that context. The environment adds empty blocks, refunds by the lock's
// sender, advances the finalized height, finalizes, toggles the pause flag and stutters.
//
// The property, as section 7.6 states it:
//
//   always( (pending and valid and not included) implies eventually( included or not pending or not valid ) )
//
// under weak fairness of IncludeClaim. Apalache has no ENABLED, so weak fairness is written out with the enabling
// predicate and the name of the last action:
//
//   always(eventually(not canInclude)) or always(eventually(lastAct == "include"))
//
// The assumption that a request which stays pending and valid stays enabled for IncludeClaim is not assumed here:
// it is the invariant `requestStaysEnabled`, checked over every reachable state. The checker mode is Apalache's
// temporal mode (`quint verify --temporal`), a search for lasso-shaped counterexamples up to the step bound, and its
// result is bounded: no fair counterexample lasso of up to that many steps. A step bound above the reachable diameter
// makes the invariant run reach every reachable state, but it does not cover every lasso (a prefix plus a loop may
// be longer). The unbounded statement is an argument outside the tool, from `requestStaysEnabled` over every
// reachable state and weak fairness; see README.md, "Conditional progress". This is conditional progress, not a
// promise of inclusion or finality.
//
// The witnesses (each is an invariant that a checker run must report violated): W2
// `noInclusionAfterPendingValid` (a reachable pending valid request that stays enabled until it is included) and W3
// `noOmissionThenRefund` (a pending valid claim omitted for a finite time, the expiry final, the claim invalid and
// the sender refunded). `fairnessNotVacuous` is a temporal property that a checker run must report violated: a
// weakly fair behaviour in which R is included exists, so the fairness assumption is not empty.

module escrowProgress {
  import escrow.LOCKS
  import escrow.ACCOUNTS
  import escrow.min2
  import escrow.claimValid
  import escrow.refundValid
  import escrow.specClaimValid

  type Request = { submitter: str, secretOk: bool }

  pure val P_MAX_HEIGHT: int = 8
  pure val P_LOCK: int = 0

  var req: Request
  var height: int
  var finLen: int
  var nextFin: int
  var nextPaused: bool
  var ended: str
  var pending: bool
  var included: bool
  var lastAct: str
  var seenPendingValid: bool   // history: some earlier state was pending, valid and not included

  pure val EXPIRY: int = LOCKS.nth(P_LOCK).expiry
  pure val SENDER: str = LOCKS.nth(P_LOCK).sender

  val lockOpen: bool = ended == ""

  val valid: bool = specClaimValid(lockOpen, req.secretOk, EXPIRY, nextFin)

  val pendingValid: bool = pending and valid and not(included)

  val canInclude: bool = pending and not(included)
    and claimValid(lockOpen, req.secretOk, EXPIRY, nextFin, nextPaused, height + 1)

  action init: bool = all {
    nondet s = ACCOUNTS.oneOf()
    nondet ok = Set(true, false).oneOf()
    req' = { submitter: s, secretOk: ok },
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

  action move(act: str, h: int, fl: int, nf: int, np: bool, e: str, pend: bool, inc: bool): bool = all {
    req' = req,
    height' = h,
    finLen' = fl,
    nextFin' = nf,
    nextPaused' = np,
    ended' = e,
    pending' = pend,
    included' = inc,
    lastAct' = act,
    seenPendingValid' = (seenPendingValid or pendingValid)
  }

  // The request's own block may be the one above the height bound: the bound limits the environment's blocks only.
  action includeClaim: bool = all {
    canInclude,
    move("include", height + 1, finLen, nextFin, nextPaused, "claim", false, true)
  }

  action emptyBlock: bool = all {
    height < P_MAX_HEIGHT,
    move("empty", height + 1, finLen, nextFin, nextPaused, ended, pending, included)
  }

  action senderRefund: bool = all {
    height < P_MAX_HEIGHT,
    refundValid(lockOpen, SENDER, SENDER, EXPIRY, nextFin, height + 1),
    move("refund", height + 1, finLen, nextFin, nextPaused, "refund", pending, included)
  }

  // The finalized height that the next block reads rises, never above the finalized prefix or the tip's height.
  action advanceFin(f: int): bool = all {
    f > nextFin,
    f <= min2(finLen, height),
    move("fin", height, finLen, f, nextPaused, ended, pending, included)
  }

  action finalizeNext: bool = all {
    finLen < height,
    move("finalize", height, finLen + 1, nextFin, nextPaused, ended, pending, included)
  }

  action togglePause: bool = move("pause", height, finLen, nextFin, not(nextPaused), ended, pending, included)

  action stutter: bool = move("stutter", height, finLen, nextFin, nextPaused, ended, pending, included)

  action step: bool = any {
    includeClaim,
    emptyBlock,
    senderRefund,
    all {
      nondet f = 0.to(P_MAX_HEIGHT + 1).oneOf()
      advanceFin(f)
    },
    finalizeNext,
    togglePause,
    stutter
  }

  // The enabling assumption of section 7.6, checked rather than assumed.
  val requestStaysEnabled: bool = pendingValid implies canInclude

  // W2 and W3 (see above): each must be reported violated.
  val noInclusionAfterPendingValid: bool = not(included and seenPendingValid)

  val noOmissionThenRefund: bool = not(ended == "refund" and seenPendingValid and not(included))

  temporal weakFairInclude: bool =
    always(eventually(not(canInclude))) or always(eventually(lastAct == "include"))

  temporal conditionalProgress: bool =
    always(pendingValid implies eventually(included or not(pending) or not(valid)))

  temporal progressUnderFairness: bool = weakFairInclude implies conditionalProgress

  temporal fairnessNotVacuous: bool = weakFairInclude implies always(not(included))
}
