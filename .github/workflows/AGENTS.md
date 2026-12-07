# Scoped rules: `.github/workflows/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `.github/workflows/` and everything below it.

**Why this directory is sensitive.** CI is the only automatic gate on `prod`, and it holds the repository's checks.

## Rules

- Every `uses:` is pinned to a full commit id with a version comment, the same pins `ci.yml` uses. Do not unpin, bump or add an action without a maintainer.
- Keep `permissions` read-only. Do not add a write permission, a secret, `pull_request_target` with a checkout of the pull request's code, or `workflow_run` chains.
- Never print, echo or upload a secret or a token. Pass untrusted values (titles, branch names, labels) through `env`, never straight into a `run:` line.
- Do not change a trigger, a job, a condition or a check so that a gate passes more easily or stops running. That includes the `production-merge` job and the repository variable `REQUIRE_PR_MERGE`.
- A new `make check` prerequisite must be added to a `targets:` list in `ci.yml`; a step fails when one is missing. Do not delete that step.
- `vendor/` holds upstream `.github/` directories. They are not this repository's workflows.
- `governance.yml` is a governance file: see [governance/policy-persistence.md](../../governance/policy-persistence.md).

The rest of the policy is in the root [AGENTS.md](../../AGENTS.md) and [governance/](../../governance/README.md).
