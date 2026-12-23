# Security policy

This file says how to report a security problem in Heartwood Core. It uses only the channels that the
IceRoot project has published. If you are an AI agent, read
[governance/security-reporting.md](governance/security-reporting.md) as well, and do not send a report
yourself without the explicit approval of the authorized user.

## Report a vulnerability privately

1. Use the [IceRoot organisation’s GitHub private reporting form](https://github.com/iceroot-network/.github/security/advisories/new).
   Sign in to GitHub and name the affected repository.
2. Email legal@mono-labs.org if you need another private channel. Mono Labs R&D LLC publishes the policy.

Keep vulnerability details out of public issues, pull requests and comments.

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

See the [IceRoot security policy](https://iceroot.com/security-policy) for the disclosure window and
the terms for good-faith research. See the [bounty programme](https://docs.iceroot.com/programs/bounties/)
for eligibility and the provisional rewards.

## Supported versions

Security fixes go only to the latest release on `prod`. While the network is a testnet, only the
latest testnet tag is supported. Node operators must upgrade to it. Older testnet tags retire when
a new testnet tag is published. No backports.
