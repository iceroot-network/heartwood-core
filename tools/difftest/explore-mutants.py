#!/usr/bin/env python3
"""Hand-made mutants of the state rules against the explorer's bounded pass.

Usage: explore-mutants.py TREE [NAME ...]

TREE is a scratch checkout of this repository (a worktree nobody else uses): every mutant edits one
source file in it and the file is put back with `git checkout` afterwards, so TREE must have no
uncommitted change in the files listed below. With names, only those mutants run. CARGO_TARGET_DIR
must be set; builds go through the caller's own wrapper if HW_RUNNER is set (for example the
build lock). For each mutant the explorer's pass runs at the profile and depth stated; the mutant
is KILLED when the pass fails and names the expected invariant, SURVIVED when it passes, and
UNEXPECTED when it fails for another reason (a build error, another invariant, a harness error).

A mutant that survives is listed with the reason when it is equivalent. Known: the handler's own
test that an account holds no name before it registers one (NR-1) is repeated by the state's
`register_on`, so removing the first alone changes nothing a transaction can see. Likewise the
journaling of the old and the new holder's account in `Ledger::transfer_name` is repeated by the
claim handler, which changes the holder's nonce (and the claimant's) in the same scope before the
transfer, so dropping those two calls alone is equivalent; the name record's own journaling is
not, and has a mutant. Dropping the supply journaling of `Ledger::credit` alone is equivalent too:
a credit is made beside a debit (a transfer) or beside the block's subtotals (the payout), and either
journals the supply counters in the same scope.

The mutants break rules the explorer's invariants are about, one each. They are a smoke check that
the invariants bite; `mutants.toml` configures cargo-mutants for the full run.
"""

import os
import subprocess
import sys

# (name, file, old text, new text, profile, depth, expected invariant)
MUTANTS = [
    ("stale-authorization", "packages/transactions/src/handlers/names/claim.rs",
     "if holder_account.map_or(0, Account::nonce) != claim.holder_nonce {", "if false {",
     "rounds4", 3, "I5"),
    ("claim-by-used-account", "packages/transactions/src/handlers/names/claim.rs",
     "    if nonce != 1 {\n        return Err(Refusal::ClaimNotFirst.into());",
     "    if false {\n        return Err(Refusal::ClaimNotFirst.into());", "rounds4", 3, "I4|SELF"),
    ("validator-name-claimable", "packages/transactions/src/handlers/names/claim.rs",
     "if holder_account.is_some_and(Account::ever_validator) {", "if false {", "rounds4", 3, "I3"),
    ("voter-registers-as-validator", "packages/transactions/src/handlers/core/validator_registration.rs",
     "if view.account.and_then(Account::vote).is_some() {", "if false {", "rounds4", 3, "I2"),
    ("last-block-exception-dropped", "packages/state/src/round_state.rs",
     "let delay = if last_of_round { 2 } else { 1 };", "let delay = 1;", "seats1", 3, "I9"),
    ("consensus-key-indexed-as-node", "packages/transactions/src/handlers/core/validator_registration.rs",
     "Membership::new(MembershipRole::Consensus, sender),", "Membership::new(MembershipRole::Node, sender),",
     "rounds4", 2, "I9"),
    ("name-recorded-for-nobody", "packages/state/src/names.rs",
     "            NameRecord {\n                holder,\n                registered_at: height,",
     "            NameRecord {\n                holder: Address::from_bytes([0; 32]),\n                registered_at: height,",
     "rounds4", 2, "I1"),
    ("transfer-count-stuck", "packages/state/src/names.rs",
     "        record.transfer_count = count;\n", "        let _ = count;\n", "rounds4", 3, "I7"),
    ("undo-forgets-names", "packages/state/src/undo/mod.rs",
     "parts.names.set(name.clone(), image.clone());", "let _ = (name, image);", "rounds4", 2, "I6"),
    ("credit-not-hosted", "packages/state/src/supply.rs",
     "        counters.hosted = counters.hosted.checked_add(amount)?;\n        Ok(())\n    }\n\n    /// `hosted(asset)` shrinks",
     "        let _ = amount;\n        Ok(())\n    }\n\n    /// `hosted(asset)` shrinks", "rounds4", 1, "I8|SELF|GENESIS"),
    # The ledger's mutators and the state machine (the glue): a record that a mutator writes
    # without journaling it is not restored by a revert (I6); a mutator that does less than it
    # says breaks the records or the digest.
    ("glue-register-name-not-journaled", "packages/state/src/ledger.rs",
     "        self.touch_name(&name);\n        self.touch_account(&holder);",
     "        self.touch_account(&holder);", "rounds4", 2, "I6"),
    ("glue-transfer-name-not-journaled", "packages/state/src/ledger.rs",
     "        let old_holder = self.names.get(name).map(|record| record.holder);\n        self.touch_name(name);\n",
     "        let old_holder = self.names.get(name).map(|record| record.holder);\n", "rounds4", 3, "I6"),
    ("glue-validator-change-not-journaled", "packages/state/src/ledger.rs",
     "        self.touch_validator(&account);\n        self.validators.put(record);\n        Ok(result)",
     "        self.validators.put(record);\n        Ok(result)", "rounds4", 2, "I6"),
    ("glue-validator-insert-not-journaled", "packages/state/src/ledger.rs",
     "        self.touch_validator(&record.account);\n        self.validators.put(record);\n        Ok(())",
     "        self.validators.put(record);\n        Ok(())", "rounds4", 1, "I6"),
    ("glue-membership-add-not-journaled", "packages/state/src/ledger.rs",
     "        if !present {\n            self.touch_key(&key);\n            self.key_index.add(key, membership);",
     "        if !present {\n            self.key_index.add(key, membership);", "rounds4", 1, "I6"),
    ("glue-membership-remove-ignored", "packages/state/src/ledger.rs",
     "            self.touch_key(&key);\n            self.key_index.remove(&key, membership);",
     "            self.touch_key(&key);", "rounds4", 3, "I9|SELF"),
    ("glue-enact-does-nothing", "packages/state/src/ledger.rs",
     "        self.validators.enact_pending(round)\n", "        Ok(Vec::new())\n", "seats1", 3, "I9"),
    ("glue-enact-not-journaled", "packages/state/src/ledger.rs",
     "        for account in &due {\n            self.touch_validator(account);\n        }\n",
     "        let _ = &due;\n", "seats1", 4, "I6"),
    ("glue-debit-supply-unrecorded", "packages/state/src/ledger.rs",
     "        self.touch_supply();\n        self.supply.record_debit(asset, amount)\n",
     "        self.touch_supply();\n        Ok(())\n", "rounds4", 1, "I8|SELF"),
    ("machine-revert-keeps-tip", "packages/state/src/machine.rs",
     "        self.tip = undo.tip;\n", "", "rounds4", 1, "I6"),
    ("machine-revert-skips-payout", "packages/state/src/machine.rs",
     "        self.ledger.restore(&undo.payout)?;\n", "", "rounds4", 1, "I6"),
    ("machine-revert-skips-round-start", "packages/state/src/machine.rs",
     "        if let Some(log) = &undo.round_start {\n            self.ledger.restore(log)?;\n        }\n",
     "", "seats1", 4, "I6"),
]


def run(tree, mutant):
    name, path, old, new, profile, depth, expected = mutant
    full = os.path.join(tree, path)
    with open(full, encoding="utf-8") as handle:
        text = handle.read()
    if text.count(old) != 1:
        return "UNEXPECTED", f"the text to replace occurs {text.count(old)} times in {path}"
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new))
    try:
        env = dict(os.environ, HW_EXPLORE_PROFILE=profile, HW_EXPLORE_DEPTH=str(depth),
                   HW_EXPLORE_SECONDS=os.environ.get("HW_EXPLORE_SECONDS", "400"))
        command = (os.environ.get("HW_RUNNER", "").split() +
                   ["cargo", "test", "-p", "heartwood-difftest", "--test", "id_explore", "--release",
                    "a_bounded", "--", "--include-ignored", "--nocapture"])
        done = subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True, check=False)
        out = done.stdout + done.stderr
        if done.returncode == 0:
            return "SURVIVED", "the pass found no broken invariant"
        for alternative in expected.split("|"):
            if "VIOLATION " + alternative in out:
                return "KILLED", "violation " + alternative
        # The genesis block is built by the state's ordinary path, which judges conservation itself:
        # a mutant it refuses is killed there, before the search starts.
        if "GENESIS" in expected.split("|") and "genesis block: State(Conservation" in out:
            return "KILLED", "the genesis block is refused by the conservation check"
        if "VIOLATION " in out:
            line = [l for l in out.splitlines() if "VIOLATION " in l][0]
            return "UNEXPECTED", line[:200]
        tail = [l for l in out.splitlines() if l.startswith("error")][:2]
        return "UNEXPECTED", " | ".join(tail) or "the pass failed without a violation"
    finally:
        subprocess.run(["git", "checkout", "--", path], cwd=tree, check=True)


def main():
    if len(sys.argv) < 2 or "CARGO_TARGET_DIR" not in os.environ:
        sys.exit(__doc__)
    tree = sys.argv[1]
    wanted = set(sys.argv[2:])
    # Every mutant is undone with `git checkout` of its file: refuse a tree that holds an
    # uncommitted change in any of them, so that work is never discarded.
    paths = sorted({m[1] for m in MUTANTS if not wanted or m[0] in wanted})
    dirty = subprocess.run(["git", "status", "--porcelain", "--"] + paths, cwd=tree,
                           capture_output=True, text=True, check=False)
    if dirty.returncode != 0 or dirty.stdout.strip():
        sys.exit("TREE is not a clean checkout of the mutated files:\n" + (dirty.stdout or dirty.stderr))
    results = []
    for mutant in MUTANTS:
        if wanted and mutant[0] not in wanted:
            continue
        verdict, why = run(tree, mutant)
        print(f"{verdict:10} {mutant[0]:34} expected {mutant[6]}  {why}", flush=True)
        results.append(verdict)
    sys.exit(0 if all(v == "KILLED" for v in results) else 1)


if __name__ == "__main__":
    main()
