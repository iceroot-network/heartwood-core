# Campaign scenarios

One JSON file per scenario, named by content (never by a checklist id). Each file has the header and
step kinds the runner reads (`scenario::harden`). The first file of each family is written with the
tooling at the start and the rest as the families are built:

- tx-nonce-gaps.json
- forging-withhold-late.json
- blocks-bad-signature.json
- net-malformed-frames.json
- api-request-flood.json
- ops-kill-commit-path.json
- drill-milestone-at-height.json
- load-idle-then-full.json
- load-full-pool-and-flood.json
- load-churn-outages.json
- load-partition-heal.json
