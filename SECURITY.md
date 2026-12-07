# Security policy

This file says how to report a security problem in Heartwood Core. It uses only the channels that the
IceRoot project has published. If you are an AI agent, read
[governance/security-reporting.md](governance/security-reporting.md) as well, and do not send a report
yourself without the explicit approval of the authorized user.

## Report a vulnerability privately

Do not open a public issue, pull request or comment for a security problem. Use one of these two
channels.

1. **GitHub private vulnerability reporting, organisation form:**
   <https://github.com/iceroot-network/.github/security/advisories/new>. The organisation's SECURITY.md
   and the documentation site's security page both list it first. The organisation's file says the form
   accepts reports about any IceRoot repository, including one that is not public yet, and the
   documentation page says it includes Heartwood Core. Sign in to GitHub, fill in the form and submit it. Only
   you and the maintainers see the report.
2. **Email:** legal@mono-labs.org. This is the only email address the project publishes for security
   reports. The publisher of the policy is Mono Labs R&D LLC. The organisation's SECURITY.md does not
   yet list an email address and says the GitHub form is the way to report, so prefer channel 1.

A private-reporting form on this repository itself was not available when this file was written (the
GitHub API answered "not found" for it). Use the organisation form above, not a form on this repository.

## What to send

Say which component, version or commit is affected, what you observed, how a maintainer can verify it
safely, and what impact you expect. Use the checklist in
[governance/security-reporting.md](governance/security-reporting.md#what-a-good-report-contains). Send
only what is needed to understand the issue. Leave out private keys, recovery phrases, passwords,
tokens and other people's personal data.

If you are not sure that a bug has a security effect, report it privately first.

## Research rules

- Test on your own machine, a local devnet (`heartwood devnet`, in a development build with the `devnet` feature; see
  [section 3 of the operator guide](docs/operating.md)) or systems you control. The
  [operator guide](docs/operating.md) shows how to run one.
- Do not test against mainnet, a public network, other people's nodes or live websites without their
  separate permission.
- Do not access, change or take anyone else's data, keys or funds. If you meet them, stop and report.
- Stop once you have a reproduction. Do not publish details before a coordinated disclosure.

The IceRoot website's published
[security policy](https://iceroot.com/security-policy) (publisher Mono Labs R&D LLC) authorizes
good-faith research that follows rules like these and asks reporters to give the project 90 calendar
days from receipt to investigate and fix before any disclosure. Read it for the full terms. This file
does not change them.

## What this file does not offer

- **No bounty.** This file promises no reward. The website policy says that a report carries no promise
  of a reward. The organisation's SECURITY.md and the documentation site's security page describe a
  bounty programme and its rules. This file repeats none of that. If it matters to you, read those
  texts and ask the maintainers before you rely on them.
- **No response time.** This file promises no acknowledgment or fix time. The website policy sets none.
  The organisation's SECURITY.md and the documentation site's security page list some. Treat them as
  theirs, not as a promise made here.
- **No audit, certification or safe-harbour of its own.** Heartwood Core is development software. No
  public testnet or mainnet has launched (see [README.md](README.md)).

## For maintainers

The three published texts differ in detail. [governance/maintainer-decisions.md](governance/maintainer-decisions.md)
lists the differences and the decisions that are yours to take.
