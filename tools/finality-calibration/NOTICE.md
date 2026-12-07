# Notice

`vendor/lisk-bft-0.3.4/` holds six files of the npm package `@liskhq/lisk-bft` 0.3.4 (April 2022), the
release that `lisk-sdk` 5.2.2 depends on, and the package's `package.json`: `finality_manager.js`,
`header_contradicting.js`, `bft.js`, `fork_choice_rule.js`, `constant.js` and `types.js` from the
package's `dist-node/`.

* Copyright: the Lisk Foundation and lightcurve GmbH, as the package's `package.json` states.
* Licence: Apache License 2.0, which is also the licence of this repository (see `LICENSE` at the
  repository root).
* Source of the files: the package tarball `lisk-bft-0.3.4.tgz` from the npm registry
  (`https://registry.npmjs.org/@liskhq/lisk-bft/-/lisk-bft-0.3.4.tgz`), registry integrity
  `sha512-AZfkB3mSmaxrirZqim5ydy7pLHy4r0Q+sYTZxae0rPm31qDgCyhSJ1pS+YDOdIP0orul1m1Pg25Xt1ntDIiPjA==`,
  sha1 `0eb5af1a5fcc2a5ce1976caa5a3a086171824ff3`, sha256
  `dbdebb4e6648be73840a6f618e55b5340f7dfb367e1477424874c26c311cf93f`.
* Changes: the trailing `//# sourceMappingURL=` comment line of each file is removed. Nothing else.
  `vendor/lisk-bft-0.3.4/SHA256SUMS` lists the sums of the files as vendored.

The package's own dependencies are not vendored. `real-deps/package.json` and `real-deps/package-lock.json`
pin the whole tree (every package with its version and sha512 integrity; all of them are under the MIT, ISC,
BSD, Unlicense or Apache-2.0 licences); `setup-real.sh DIR` installs it with `npm ci --ignore-scripts`.
`lisk_env.js` loads the vendored files with those real packages (`lisk-codec`, `lisk-chain`,
`lisk-cryptography`, `lisk-utils`, `debug`). Only `@liskhq/lisk-db`, the on-disk database that
`lisk-chain` loads and the finality code never calls, is replaced by an empty class.

`run.js` and `compare.py` (the first calibration, kept as a cross-check) run the same four finality files
with small stand-ins for the state store, the validator list, the codec and the address function.

The files are test fixtures; no Heartwood binary contains them.
