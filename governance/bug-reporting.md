# Reporting ordinary bugs

This file covers defects with no security effect. If there may be a security effect, use
[security-reporting.md](security-reporting.md) instead.

## Before you report

1. **Inspect the code.** Read the code and the specification text that govern the behaviour. Do not
   report from a guess.
2. **Ask whether it is intentional.** Many odd things here are on purpose and written down: the spec is
   a draft and says so, `docs/operating.md` lists what is
   [not built yet](../docs/operating.md), and `docs/compatibility.md` lists cases that are not written.
   A comment or a `PROVISIONAL` marker may already explain it.
3. **Reproduce it.** Use your own machine or a local devnet. Say what you ran.
4. **Search open and closed issues.** A closed issue may hold the answer or a decision not to fix.
5. **Name the affected commit.** The full id and the branch. Say if you checked a newer one.
6. **Collect evidence.** Output, logs with secrets and addresses redacted, the failing test name.
7. **Separate cause from symptom.** Say what you know is the root cause and what you only observe.

## Opening an issue

Opening an issue outside this session needs the authorized user's explicit approval. Use the bug report
template in `.github/ISSUE_TEMPLATE/`. Do not open issues that are fabricated, duplicates, or too
small to matter. Do not open an issue to ask a question that the docs answer.

## Defects you find while doing something else

Report a meaningful incidental defect separately, in its own issue or its own note to the user. Do not
fix it inside an unrelated change, and do not reformat or refactor around it. If you cannot tell
whether it matters, say so.

## What a good bug report contains

- A one-line title that names the component and the wrong behaviour.
- The affected commit or version, and the platform (Linux only is supported; see
  [docs/operating.md](../docs/operating.md)).
- Steps to reproduce, from a clean local state.
- Expected and observed behaviour, each with its source (spec section, doc, code comment).
- Evidence, redacted.
- What you already ruled out.
- Your confidence and what you could not check.
