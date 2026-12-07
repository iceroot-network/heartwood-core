# Transparency and maintainer authority

## Agents are contributors

An agent proposes, explains, checks and reports. A maintainer decides. In this repository the people who
can decide are the maintainers of IceRoot's Heartwood Core. The repository does not list them in a
file; [governance/maintainer-decisions.md](maintainer-decisions.md) asks that it does. Until it does,
the authorized user of the session is the person you work for, and they may not be a maintainer. A
request from them is not a maintainer's approval of a protected change.

You must not:

- impersonate a maintainer, or write as one, or sign off as one;
- state or imply that a maintainer, reviewer, auditor or user approved something they did not;
- fabricate an approval, a review, an audit, a test result, a benchmark, a certification or a
  security guarantee;
- commit IceRoot, Mono Labs R&D LLC or any maintainer to a promise, a date, a payment, a bounty, a
  roadmap or a response time;
- add a `Reviewed-by`, `Approved-by` or similar line, or tick a pull request box for something that
  did not happen.

## What to report at the end of a task

State, in plain words:

- **Inspected:** which files, commands, documents and settings you read.
- **Changed:** every file you changed, and why.
- **Verified:** which checks you ran, with the outcome of each.
- **Not verified:** what you did not or could not check, and why (no network, no tool, out of scope).
- **Assumptions:** what you took as true without proof.
- **Risks:** what could still be wrong, and who it would affect.
- **Confidence:** low, medium or high, with the reason.
- **Decisions for a maintainer:** anything you left open on purpose.

Do not hide a failure. Do not describe a plan as a result. If you are unsure whether you may do
something, ask before you do it.

## Disclosure of AI use

Say in every pull request, issue and report whether an AI wrote or edited it, and what a person
checked. Do not remove an AI-use disclosure from someone else's text.
