#!/usr/bin/env python3
"""Mutation checks of the asset stage's rules, run in a scratch worktree nobody else uses (`make ac-mutants AC=n`).

Usage: ac-mutants.py TREE --ac N [--only NAME ...] [--dry-run]

TREE is a scratch checkout of this repository (a worktree nobody else uses). Each mutant is an exact source text pair
in one file of it: the file is changed, the gate command named for the mutant runs through the caller's runner
(HW_RUNNER, for example the build lock and `heavy`; CARGO_TARGET_DIR must be set), and the file is put back with
`git checkout` afterwards. The scratch tree is never committed. The mutant is

  KILLED      the command failed and its output names the test that is meant to kill it,
  SURVIVED    the command passed: the rule is not guarded,
  UNEXPECTED  the command failed without naming that test (a build error, or another test),
  NOT RUNNABLE  the source text is not in the tree: the file is missing or the text is not there exactly once (the
              owning group has not built the rule, or has not given its lines).

A milestone's mutants are those of 1 to N. The target fails unless every one of them is KILLED: a mutant that cannot
run is not a kill, and a list that runs nothing is not a pass. This tool changes source text and runs tests; it
writes no transaction, no signature and no input of any kind.

The AC-1 list is the seven of the plan's section 7.9 and the exit reader's: a creation whose revert credits the list
instead of debiting it; an exit that raises `issued`; an exit that leaves `hosted` unchanged; an exit of ROOT
accepted; an accept by an account that is not the pending holder; the AssetID without the genesis hash; a `seedbed.*`
key allowed to go false; the exit reader answering `migrated_out` for ROOT. The later milestones' are those of 7.9
that belong to them. A mutant whose lines are owed by its group is listed with `old` and `new` empty; the group names
the lines and the killing test in its report and the integrator enters them here.
"""

import os
import shlex
import subprocess
import sys

def cargo(package, *args):
    return ["cargo", "test", "--locked", "-p", package, *args]


CRYPTO_VECTORS = cargo("heartwood-crypto", "--test", "ac_vectors")
CRYPTO_LOADER = cargo("heartwood-crypto", "--test", "ac_loader")
CRYPTO_TX = cargo("heartwood-crypto", "--test", "ac_transactions")
CRYPTO_FLOOR = cargo("heartwood-crypto", "--test", "ac_floor")
STATE_LIB = cargo("heartwood-state", "--lib")
RULES = lambda n: cargo("heartwood-transactions", "--test", n)  # noqa: E731

# (name, milestone, owning group, file, old text, new text, gate command, the test that must name it)
# The last member is a text a failing test's name contains; "" says any failing test kills it.
# A mutant whose lines are not given yet carries None in the three places: its group gives them.
OWED = None
MUTANTS = [
    ("create-revert-keeps-the-record", 1, "1b", "packages/state/src/assets/registry.rs",
     "            None => {\n                self.records.remove(&id);\n            }", "            None => {}",
     STATE_LIB, ""),
    ("exit-raises-issued", 1, "1c", "packages/transactions/src/handlers/assets/exit.rs",
     "ledger.record_exited(body.asset, amount)?;", "ledger.record_issued(body.asset, amount)?;",
     RULES("ac1_properties"), "rules_exit_counters"),
    ("exit-leaves-hosted-unchanged", 1, "1b", "packages/state/src/supply.rs",
     "            .hosted\n            .checked_sub(amount)\n            .ok_or(StateError::Invariant(\"a debit is larger than hosted\"))?;",
     "            .hosted\n            .checked_sub(Amount::ZERO)\n            .ok_or(StateError::Invariant(\"a debit is larger than hosted\"))?;",
     STATE_LIB, ""),
    ("exit-of-root-accepted", 1, "1c", "packages/transactions/src/handlers/assets/exit.rs",
     "        if body.asset.is_root() {\n            return Err(Refusal::RootCannotExit.into());",
     "        if false {\n            return Err(Refusal::RootCannotExit.into());",
     RULES("ac1_rules"), ""),
    ("accept-by-non-pending", 1, "1c", "packages/transactions/src/handlers/assets/authority.rs",
     "            if pending == Some(*sender) {", "            if true {",
     RULES("ac1_negative"), ""),
    ("asset-id-without-genesis-hash", 1, "1a", "packages/crypto/src/assets/id.rs",
     "&[&chain, genesis_hash, creator.as_bytes(), &nonce],", "&[&chain, creator.as_bytes(), &nonce],",
     CRYPTO_VECTORS, "native_asset_ids_answer_every_record"),
    ("seedbed-key-allowed-false", 1, "1a", "packages/crypto/src/managers/seedbed.rs",
     ".find(|key| values.switch(key) == Some(false))", ".find(|key| values.switch(key) == Some(true) && false)",
     CRYPTO_LOADER, "the_release_loader_answers_every_check_record"),
    ("exit-reader-counts-root-as-migrated-out", 1, "1c", "packages/crypto/src/assets/exit_read.rs",
     "        counted_as: if asset_is_root {", "        counted_as: if !asset_is_root {",
     CRYPTO_TX, "exit"),
    ("unlock-check-strict", 2, "2c", "packages/transactions/src/handlers/escrow/time_lock.rs",
     "                && unlock_slot > env.ctx.slot", "                && unlock_slot >= env.ctx.slot",
     RULES("ac2_rules"), ""),
    ("surcharge-counted-once", 2, "2c", "packages/crypto/src/utils/fee_floor.rs",
     "let entries = u128::from(transfer.units().max(1));", "let entries = 1_u128;",
     CRYPTO_FLOOR, ""),
    ("invariant-ignores-escrow", 2, "2b", "packages/state/src/supply.rs",
     "let expected = held.checked_add(escrow).ok();", "let expected = Some(held);",
     STATE_LIB, ""),
    ("escrow-counted-in-vote-weight", 2, "2d", "packages/state/src/ledger.rs",
     "        after.debit(entry.asset, amount)?;\n        self.write_account(entry.sender, after.exists().then_some(after))?;\n",
     "        after.debit(entry.asset, amount)?;\n        let before_lock = self.accounts.get(&entry.sender).cloned();\n"
     "        self.write_account(entry.sender, after.exists().then_some(after.clone()))?;\n"
     "        self.vote_weights.account_changed(Some(&after), before_lock.as_ref())?;\n",
     STATE_LIB, "escrowed_units_carry_no_vote_weight"),
    ("refund-at-the-expiry-refused", 3, "3a", "packages/transactions/src/handlers/escrow/htlc.rs",
     "        if finalized(env)? < expiry_height {", "        if finalized(env)? <= expiry_height {",
     RULES("ac3_rules"), ""),
    ("claim-judged-by-height", 3, "3a", "packages/transactions/src/handlers/escrow/htlc.rs",
     "        if finalized(env)? >= expiry_height {", "        if env.ctx.height >= expiry_height {",
     RULES("ac3_rules"), ""),
    ("makers-nonce-not-advanced", 4, "4b", "packages/transactions/src/handlers/swap.rs",
     "        advance_holder_nonce(ledger, maker)?;", "        let _ = maker;",
     RULES("ac4_rules"), ""),
    ("offer-signed-under-transaction-tag", 4, "4a", "packages/crypto/src/transactions/verifier.rs",
     "binding.message(SigningTag::Offer, swap.offer().id().as_bytes())",
     "binding.message(SigningTag::Transaction, swap.offer().id().as_bytes())",
     RULES("ac4_rules"), ""),
]

BUILD_ERROR_MARKERS = ("could not compile", "error[E", "error: aborting due to")


def selected(mutants, ac, only=()):
    """The mutants of the milestones 1 to `ac`, narrowed to `only` names when given."""
    return [m for m in mutants if m[1] <= ac and (not only or m[0] in only)]


def locate(tree, mutant):
    """None when the mutant can run in `tree`, else the reason it cannot (NOT RUNNABLE)."""
    name, _, group, path, old, new, command, expected = mutant
    if old is None or new is None or command is None or expected is None:
        return f"the lines and the killing test are owed by group {group}"
    full = os.path.join(tree, path)
    if not os.path.isfile(full):
        return f"{path} is not in the tree (group {group} has not built it)"
    with open(full, encoding="utf-8") as f:
        count = f.read().count(old)
    if count != 1:
        return f"the text is in {path} {count} times, exactly once is needed"
    return None


def classify(returncode, output, expected):
    """KILLED, SURVIVED or UNEXPECTED for one run of a mutant's gate command."""
    if returncode == 0:
        return "SURVIVED"
    if any(marker in output for marker in BUILD_ERROR_MARKERS):
        return "UNEXPECTED"
    # The per-test lines, not the exit code, say which test failed: a line `test <name> ... FAILED`
    # whose name contains `expected` (any name when `expected` is empty).
    named = any(
        line.startswith("test ") and line.rstrip().endswith("FAILED") and expected in line.split(" ... ")[0]
        for line in output.splitlines()
    )
    return "KILLED" if named else "UNEXPECTED"


def git(tree, *args):
    return subprocess.run(["git", "-C", tree, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, check=False)


def run_mutant(tree, mutant, runner):
    name, _, _, path, old, new, command, expected = mutant
    full = os.path.join(tree, path)
    with open(full, encoding="utf-8") as f:
        text = f.read()
    try:
        with open(full, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new, 1))
        done = subprocess.run(runner + command, cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, check=False)
        return classify(done.returncode, done.stdout, expected)
    finally:
        restored = git(tree, "checkout", "--", path)
        if restored.returncode != 0:
            print(f"ac-mutants: {path} could not be put back: {restored.stdout.strip()}", file=sys.stderr)


def main(argv):
    tree, ac, only, dry = None, 0, [], False
    it = iter(argv)
    for arg in it:
        if arg == "--ac":
            ac = int(next(it, "0"))
        elif arg == "--only":
            only.append(next(it, ""))
        elif arg == "--dry-run":
            dry = True
        elif tree is None and not arg.startswith("-"):
            tree = arg
        else:
            raise SystemExit("usage: ac-mutants.py TREE --ac N [--only NAME ...] [--dry-run]")
    if tree is None or ac not in (1, 2, 3, 4):
        raise SystemExit("usage: ac-mutants.py TREE --ac N [--only NAME ...] [--dry-run]")
    chosen = selected(MUTANTS, ac, only)
    if not chosen:
        print(f"NOT RUNNABLE: no mutant is listed for milestone {ac}")
        return 1
    if not dry and not os.environ.get("CARGO_TARGET_DIR"):
        raise SystemExit("ac-mutants: CARGO_TARGET_DIR must be set (and the tree must be a scratch worktree)")
    runner = shlex.split(os.environ.get("HW_RUNNER", ""))
    results = []
    for mutant in chosen:
        reason = locate(tree, mutant)
        if reason is None and not dry:
            dirty = git(tree, "status", "--porcelain", "--", mutant[3]).stdout.strip()
            if dirty:
                raise SystemExit(f"ac-mutants: {mutant[3]} has an uncommitted change in {tree}; use a scratch worktree")
            verdict = run_mutant(tree, mutant, runner)
        elif reason is None:
            verdict = "RUNNABLE"
        else:
            verdict = "NOT RUNNABLE"
        results.append((mutant, verdict, reason))
        suffix = f"  ({reason})" if reason else ""
        print(f"{verdict:<13} AC-{mutant[1]} {mutant[0]:<38} group {mutant[2]}{suffix}")
    counts = {}
    for _, verdict, _ in results:
        counts[verdict] = counts.get(verdict, 0) + 1
    print("ac-mutants: " + ", ".join(f"{n} {v}" for v, n in sorted(counts.items())))
    killed = counts.get("KILLED", 0)
    if dry:
        return 0
    if killed != len(results):
        print("FAIL every mutant of the milestone must be KILLED")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
