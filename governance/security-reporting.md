# Security reporting

This file tells an AI agent what to do when it finds, or is asked about, a possible security problem in
Heartwood Core. [SECURITY.md](../SECURITY.md) is the policy. Read it first, every time, because the
channels in it can change.

## What counts as security-sensitive

Treat a finding as security-sensitive until a maintainer says otherwise if it could involve any of:

- consensus safety or liveness, or finality (two conflicting final blocks, a stall, a wrongly accepted
  or refused block);
- a cryptographic weakness, a signature bypass, a verifier that accepts what it should refuse, or a
  domain-separation or replay gap;
- authentication or authorization failure, including who may send which transaction type;
- an unauthorized state transition, a double spend, or any way to change supply (issue, burn,
  conservation) outside the rules;
- validator impersonation, double-signing protection that can be bypassed, or key exposure;
- remote code execution, memory-safety failure, or a crash reachable from the network;
- network denial of service or resource exhaustion (memory, disk, file handles, CPU, bandwidth);
- state corruption, or a store that can be left inconsistent;
- supply-chain risk (a changed vendored crate, a dependency that escapes `deny.toml`, a build script);
- a broken invariant that the specification states (for example the conservation check, the 249-byte
  header, the nonce rule).

If you are unsure, treat it as sensitive and use the private route.

## What you do

1. **Read [SECURITY.md](../SECURITY.md).** Use only the channels it names. Do not invent an address, a
   form, a bounty, a response time or a promise.
2. **Stop spreading it.** Do not put the finding in an issue, pull request, commit message, branch
   name, test name, code comment, log, chat channel or any other public or shared place.
3. **Tell the authorized user, privately,** in this session. Say what you found and how sure you are.
4. **Prefer GitHub private vulnerability reporting where it is enabled.** SECURITY.md names the form
   that was available when it was written. Check it again; if the form is gone or the repository has its
   own, say so.
5. **If private reporting is unavailable,** prepare a confidential report as a local file held by the
   user outside the repository, and point the user to the verified official channel in SECURITY.md.
   Do not commit the file. Do not email it yourself.
6. **Ask before you submit.** Sending a report outside this session, on any channel, needs the explicit
   approval of the authorized user for that report.
7. **Do not disclose publicly before coordinated disclosure.** That includes your own write-up, a
   proof of concept and a fix that makes the problem obvious. The window is the one SECURITY.md states.
8. **Test only where it is safe.** Reproduce on your own machine or a local devnet (`heartwood devnet`, a development
   build with the `devnet` feature, see [docs/operating.md](../docs/operating.md) section 3). Never test against a public network,
   production infrastructure or someone else's node. Never run the attack tool, crafted-input tests or
   fuzzers on a hunch; see [testing.md](testing.md).

## What a good report contains

- **Title.** One line, no exploit detail that a bystander could use.
- **Affected version, branch and commit.** The full commit id, and `heartwood version --verbose` output
  if you have a build.
- **Components, files and functions.** Paths and names, with line numbers as of that commit.
- **Root cause.** The mistake in the code or the rule, not only the symptom.
- **Preconditions.** Who can trigger it, with what access, on which network type.
- **Isolated reproduction.** Exact steps or a test, on your own machine or local devnet.
- **Expected and observed behaviour.** What the specification or code comments require, and what
  happened.
- **Impact.** Who is hurt, what is lost or stopped, and what it needs from an attacker.
- **Severity and why.** Critical, High, Medium or Low, with the reasoning. If you cannot justify a
  level, say "not rated". Never raise a level to get attention.
- **Evidence.** Command output, logs (redacted), test names. No secrets.
- **Remediation.** A suggestion, kept apart from the finding. A suggestion is not a fix to push.
- **Verification status.** What you ran, what you could not run, what is only read from the source.
- **Confidence.** Low, medium or high, with the reason.

## Classify before you report

| Class | Meaning | What to do |
| --- | --- | --- |
| Confirmed | Reproduced in isolation, and the cause is understood | Private report |
| Suspected | A credible path from the code, not yet reproduced | Private report, labelled suspected, with what is missing |
| Theoretical | Needs an assumption that you cannot show holds here | Tell the user. Report only if the user wants it, labelled theoretical |
| Ordinary defect | A bug with no security effect | [bug-reporting.md](bug-reporting.md) |

Do not send speculative volume. One clear report is worth more than ten uncertain ones. Do not inflate
severity. Do not turn a hardening wish into a vulnerability. [docs/hardening.md](../docs/hardening.md)
already separates what the nodes enforce from friction and advice; use the same care.

## Things that look like findings and are not

- The devnet seeds in `tools/devnet-fixtures/` are public on purpose. Its README says no network that
  holds value may use them. Using them on a value-holding network would be a finding; their existence
  is not.
- `plaintext` seeds on a network named `devnet` or `devnet-<name>` are allowed there by design and
  refused elsewhere.
- Items the specification marks `PROVISIONAL` are open design points, not defects.

## Incidental findings

If you find a security-sensitive problem while doing other work, stop the other work on that part,
report privately as above, and do not mix a fix for it into an unrelated change.
