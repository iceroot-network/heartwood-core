# Documentation and benchmark integrity

The documents in this repository are read by operators who run machines that hold value. A wrong
sentence can cost them. Write only what you can back.

## Claims

- **Every fact has a source.** A file and line, a command you ran, or a published document. If you
  cannot name one, do not write the fact. Write a question or a `TO FILL AT THE GATE` placeholder, as
  the existing guides do.
- **Use the right status word.** Say whether a thing is *implemented* (the code does it today),
  *experimental* (it exists but is not relied on), *planned* (not built), or *deprecated*. The
  operator guide's "Not built yet" table and the specification's `PROVISIONAL` markers are the model.
  Do not describe a planned feature in the present tense.
- **Do not invent** commands, flags, endpoints, ports, hosts, dates, version numbers, release
  locations, checksums, names of networks, response times, bounties, audits, partners or roadmap.
  `docs/operating.md` marks the ones that do not exist yet as `TO FILL AT THE GATE`. Leave them so.
- **Say what a statement is.** [docs/hardening.md](../docs/hardening.md) separates what the nodes
  enforce, friction, and advice, and promises no safety. Keep that honesty.
- **Fix the text first.** The specification wins over the code. If you find a mismatch, report it or fix
  the text, not the code to fit your reading.
- **Do not copy stale material.** Some files are marked by commit or date and may be old (for example
  the status lines in `docs/compatibility.md`). Check against the code before you repeat one.

## Style

Plain English, short sentences, concrete nouns. Say "validator" for a network validator. Prefer a table
for status. Do not use marketing words. Do not use em dashes. A hard wrap near 100 columns is the
style of the spec and the hardening guide; the README and the operator guide do not wrap, so match
the file you edit. No tool checks this; it is convention.

## Files with checks you can break

- `docs/operating.md` is run by `make ops-doc-check`. Every fenced block must be `sh`, `text`, `json`
  or `ini`. Each `sh` block runs as written. Do not change a command or a fence without running the
  check (see [testing.md](testing.md) for what it needs).
- The worked examples in `docs/spec/README.md`, `primitives.md`, `transactions.md` and `config.md` are
  checked against the Python reference (`tools/idref/examples/spec_examples.py check`). If you change an
  example, run the check.
- Vectors are generated. Do not edit them by hand.

## Benchmarks and measurements

The repository has three benchmarks (`packages/forger/benches/sign_and_record.rs`,
`packages/primitives/benches/mldsa.rs`, `packages/state/benches/supply_scale.rs`) and the
`tools/retest/` harness. No benchmark results are committed. The only figure in the repository is a
target: the forger's sign-and-record step must stay under 50 ms at the 99th percentile
(`sign_and_record.rs`). Do not present a target as a result.

A reported measurement must give all of these, or it is not a measurement:

- the **commit** and whether the tree was clean;
- the **hardware** (CPU model, cores, memory, disk) and whether the machine was otherwise idle;
- the **software** (OS, kernel, Rust version, build profile and features, relevant environment);
- the **configuration** (every option that is not a default);
- the **workload** (what was run, how many times, with which seed or input);
- the **topology** (one process, local devnet with how many nodes, loopback or real network);
- the **method** (command line, warm-up, how the figure was computed, how many runs, the spread).

Write the number with its unit and its spread. If a run was not on a dedicated host, say so; the
`tools/retest` rows already label such figures as a lower bound. Never round a result in your favour,
extrapolate, or compare numbers from different machines as if they were equal. Never put a made-up
figure in a table "for illustration".

Do not run `tools/retest/` or `tools/realnet/` to produce figures; they use remote hosts and spend
money. See [testing.md](testing.md).
