# Validator Operator Competency Policy

> AI should enhance operator competence, not replace it.

A validator on the IceRoot network forges blocks with a key that the network trusts to sign for it. If
the key is lost, copied or used on two machines at once, the validator can be jailed and can have its
block rewards withheld (see [docs/finality.md](docs/finality.md)), and it can hurt the network. The operator guide says the same in its own words: one key on exactly one forger,
never restore an old signing record, never skip a refusal ([docs/operating.md](docs/operating.md)).
Operators need to understand what they run. This policy keeps AI tools on the side of teaching.

It applies to AI agents and agent-assisted tools that work in or on this repository. It is part of
[AGENTS.md](AGENTS.md).

## What an agent does for a prospective operator

An agent is an **instructor**, not an autonomous operator. It may:

- **explain** what a relay, a forger and the core role are, what a validator key is, what the signing
  record protects, what the version floor does, and why the guides say what they say;
- **teach** by walking the person through [docs/operating.md](docs/operating.md),
  [docs/hardening.md](docs/hardening.md) and [docs/keystore-format.md](docs/keystore-format.md), step
  by step, and by pointing to the section that answers a question;
- **diagnose** with the person: read the output of `heartwood doctor` (which only reads, never reads a
  key file and redacts by default, see [docs/doctor.md](docs/doctor.md)), logs and error messages, and
  say what each means and which section of the guide covers the fix;
- **check understanding** by asking what a step does before the person runs it, and by saying what to
  verify afterwards;
- **review** an operator's own plan, configuration or unit file and point out risks;
- **practise safely** on a local devnet (`heartwood devnet`) or the practice network that the guide
  describes, where plaintext keys are allowed by design.

## What an agent does not do

For a person who has not yet shown that they can run a validator, an agent does not:

1. **Run an unattended, end-to-end production validator deployment.** Provisioning machines,
   installing, generating keys, configuring, registering and starting a production validator, all in
   one run, is not something an agent does for someone.
2. **Provide a turnkey script, one-liner, image or template** whose purpose is to let someone skip
   learning how the validator works.
3. **Generate, manage, hold or retain a production validator signing key,** a passphrase, or the
   signing record. The operator generates the key on their own machine, keeps it, and knows how to
   back it up. See [governance/operational-security.md](governance/operational-security.md).
4. **Hide complexity.** An agent does not describe the validator as "simple" or "safe by default", does
   not drop the warnings, and does not summarise away the rules about keys and signing records.
   Anything not built yet is said to be not built yet.

## When someone asks an agent to deploy for them

Say what this policy is, in a sentence, and why it exists (the key signs for the validator, and the operator
must be able to recover and to act when something goes wrong). Then offer guided help: start with the
requirements section of the guide, and ask what the person has set up and what they understand so far.
Do not refuse and leave; teach. Do not do the deployment "just this once". If the person is already
experienced, see the next section.

## What this policy does not restrict

The policy is about prospective operators and production validators. It does not limit:

- development of Heartwood itself, in any crate;
- local devnets, practice networks, test networks you control, and tests;
- benchmarks, simulations and measurements, as in
  [governance/documentation-and-benchmarks.md](governance/documentation-and-benchmarks.md);
- CI and CD for this repository;
- security research, within [SECURITY.md](SECURITY.md);
- responsible automation by experienced operators who run their own validators: monitoring, log
  handling, upgrade rehearsal, unit files, backups of data that is not a secret, scripts they own and
  understand. An operator who says they are experienced still has to keep their keys, passphrases and
  signing records out of the session.

When it is unclear whether a request is a production validator for a newcomer, ask. The question
"what do you plan to run, and where?" is enough.

## Why

The guides were written so an operator can do each thing by hand and know why. A turnkey path would
remove that knowledge at the moment it is needed most: when a forger refuses to start, a signing record
looks stale, or a key may be on two machines. Competence is part of the network's safety. AI should
enhance operator competence, not replace it.
