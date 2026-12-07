# Decisions only a maintainer can take

This file lists the open points that the governance work could not settle from the repository or the
GitHub settings. Each item says what was found and what is needed. Remove an item when it is settled.

## 1. Which security text governs, and the contact

The project has three published security texts. They differ.

| Source | Channel | Response promises | Bounty |
| --- | --- | --- | --- |
| Website, `src/data/legal/SECURITY.md` (iceroot.com/security-policy), effective 1 December 2026 | Email legal@mono-labs.org only | None. Asks for 90 calendar days from receipt to fix | "No promise of a reward"; rules apply if a programme is published |
| Documentation site, `src/content/docs/security.md` | GitHub private reporting form on the organisation `.github` repository first; email legal@mono-labs.org as well | Acknowledgment in 3 working days, rating in 14 days, updates every 14 days, advisory within 90 days, fix targets 30 and 90 days | Points to a bounty programme |
| Organisation `.github` repository, `SECURITY.md` | The same GitHub form only; says an email address "will be added" once its inbox is watched | The same as the documentation site | A table of ROOT amounts, provisional |

Other differences: the two `security.txt` files (website and documentation site) both list the email
and the form, in opposite order, and expire on different dates (2027-11-30 and 2027-09-27). The website's
own SECURITY.md lists email only, while its `security.txt` lists both. The documentation page says its
governing terms are the website policy, which has none of its response promises.

`SECURITY.md` in this repository lists both channels, promises no response time and no bounty, and says
so. **Decision needed:** which text governs; whether the website policy should add the form; whether the
promises are binding; whether to update the two other sites to match. This file does not change those
repositories.

Also: `legal@mono-labs.org` is a legal contact. **Decision needed:** whether a security address is to
be created, and who watches it.

## 2. Private vulnerability reporting on this repository

The GitHub API answered "not found" for private vulnerability reporting on the core repository, and
enabled for the organisation `.github` repository. `docs/operating.md:1799-1800` (section 21) tells
operators to use "private vulnerability reporting for this repository". `docs/hardening.md:252` only
points to that section. Secret scanning, push protection and Dependabot security updates were reported
as disabled for the repository.
**Decision needed:** enable private reporting here, or change that sentence to match
`SECURITY.md`. `docs/operating.md` is outside this branch's scope: it is executed by
`make ops-doc-check`, and the freeze covers the candidate. `docs/hardening.md` only points to section 21, so it follows whatever is decided there.

## 3. Branch protection, rulesets and required checks

Found: no branch protection and no ruleset on `dev`; on `prod`, pull request review required with 0
approvals, `require_code_owner_reviews` false, no required status checks, administrators enforced.
**Decision needed:** require code-owner review and the governance check on `dev` and `prod`, and
decide who may set the `governance-approved` label. See
[policy-persistence.md](policy-persistence.md).

## 4. CODEOWNERS

No team exists on the repository and no maintainers file exists. The organisation README names
Mono Labs R&D LLC as led by Nayiem Willems (github.com/NayiemW), and GitHub lists two admin
collaborators. `.github/CODEOWNERS` names only `@NayiemW`. **Decision needed:**
who else owns which paths, whether to create a team such as `@iceroot-network/maintainers`, and a
second owner, because GitHub does not count an author's own approval and a single owner cannot
approve their own pull request.

## 5. Scoped AGENTS.md files cannot sit in their directories yet

The freeze forbids new files under `packages/` and `vendor/`, and `make check-vendor` fails on any file
added under `vendor/` (it compares every file to `vendor/MANIFEST.sha256`). The scoped files are
therefore in [scoped/](scoped/README.md). **Decision needed:** after the freeze, whether to copy them
into their directories (not `vendor/`) and with what link depth. Only `.github/workflows/AGENTS.md` is in
place.

## 6. README, mirror text and CONTRIBUTING

`README.md` still says the repository is "published as a read-only mirror" and links the organisation's
SECURITY.md and CONTRIBUTING.md. This repository is the private development repository. The README
section added by this branch links the local files. **Decision needed:** whether to correct the Status
and Contribute text, and whether the organisation's CONTRIBUTING.md and this repository's
`CONTRIBUTING.md` should be kept in step. The issue template links name this repository
(`iceroot-network/heartwood-core`); keep them aligned with the public repository.

## 7. Facts found that are not governance, for the maintainers

- `README.md` says `make check` also runs `make test-p2p`, `test-forger` and
  `test-cli`. The `Makefile` does not.
- CI runs only on a push to `prod`. The `verify` lint step "Every prerequisite of make check is in a
  part" compares the prerequisites of `make check` to the `targets:` lists in `ci.yml`. A local run of
  that step's logic at `385778a9` reported five prerequisites that no part runs: `fuzz-manifest`,
  `partition-tool-test`, `release-tool-test`, `testpeer-tool-test`, `test-targets`. The latest `prod`
  run read from GitHub (2 December 2026) concluded failure, at that step and at the `selftest` and
  `check-vendor-test` parts. Whether the candidate's CI is meant to pass is yours to decide. The files
  involved are frozen.
- `deny-tools.toml` ignores `RUSTSEC-2026-0173` with the note "review by 2026-11-30", which has passed.
- `docs/compatibility.md` lists 16 fuzz targets; `fuzz/Cargo.toml` registers 19.
- `README.md`'s component table omits `primitives`, `keystore`, `memlock`, `finality` and `indexer`.
- `NOTICE` says Heartwood is "not compared with Solar Core"; the README's Compatibility section reports
  comparisons.
- The two version commits of the candidate are not in this checkout (the workspace version is already
  0.1.0), and `docs/compatibility.md` is stamped at commit `7ee907ce`, which is not in this checkout.
- Two more workflows (`key-test.yml`, `review.yml`) are listed by GitHub as active but are not in this
  tree.

## 8. The `governance-approved` marker and the governance workflow

CI on pull requests did not exist. `.github/workflows/governance.yml` is new and runs on pull requests to
`dev` and `prod`. **Decision needed:** whether to keep it, whether to make it a required check, and
whether the label name suits you.

## 9. Policies that only the maintainers can write

This repository documents no procedure for retiring or adding a cryptographic algorithm, no
side-channel policy, no threat model, no activation procedure for a consensus change, no release
procedure or stage-gate definition. The governance files say agents must not invent them.
