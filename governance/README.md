# Governance of AI agents in Heartwood Core

This directory holds the detailed rules for AI agents and agent-assisted contributors. The short version
is [AGENTS.md](../AGENTS.md), which is canonical. If a file here seems to disagree with it, the stricter
reading applies and you should tell a maintainer.

The rules are about this repository only. They do not restrict what maintainers decide, and they say
nothing about how other IceRoot repositories are run.

## What is here

| File | Topic |
| --- | --- |
| [security-reporting.md](security-reporting.md) | Responsible disclosure, report quality, classification of findings |
| [bug-reporting.md](bug-reporting.md) | Ordinary bugs: how to check, search, evidence and when to ask |
| [contributions.md](contributions.md) | Standards for AI-assisted changes |
| [cryptography.md](cryptography.md) | ML-DSA-65, hashes, key files, vendored verifier, randomness, secrets |
| [consensus.md](consensus.md) | Consensus-critical paths and invariants |
| [rust-and-dependencies.md](rust-and-dependencies.md) | Lints, unsafe code, panics, arithmetic, cargo-deny, vendoring |
| [testing.md](testing.md) | The verified commands, what they cover, what no gate runs |
| [documentation-and-benchmarks.md](documentation-and-benchmarks.md) | Claims, measurements, status words |
| [operational-security.md](operational-security.md) | Keys, credentials, destructive actions, untrusted input |
| [release-and-freeze.md](release-and-freeze.md) | The release procedure as it exists, and the code freeze |
| [transparency-and-authority.md](transparency-and-authority.md) | What to report, who decides |
| [policy-persistence.md](policy-persistence.md) | Protecting these files, and the limits of enforcement |
| [maintainer-decisions.md](maintainer-decisions.md) | Open questions for the maintainers |
| [scoped/](scoped/README.md) | Rules for security-critical directories |
| [check-governance.sh](check-governance.sh) | Offline check of these files |

The Validator Operator Competency Policy is [VALIDATOR_POLICY.md](../VALIDATOR_POLICY.md) at the root.

## Style of these files

Plain English, short sentences, one topic per file. Each rule says what is enforced by a tool, what is
only a convention, and what is advice, in the way [docs/hardening.md](../docs/hardening.md) does. A fact
that the repository cannot back is written as a question for the maintainers, not as a statement.

## Checking the files

```sh
sh governance/check-governance.sh
```

The script needs no network. It checks that the required files exist, that `CLAUDE.md` imports
`AGENTS.md`, that relative links resolve, that every scoped `AGENTS.md` carries its header and links
back to the root, and that no unknown email address appears. In a pull request run it also needs the
maintainer's marker when governance files change. The honest limits are in
[policy-persistence.md](policy-persistence.md).
