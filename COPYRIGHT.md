# Copyright

Copyright (C) 2026 Mono Labs R&D LLC. All rights reserved except as granted
by the licences listed in REUSE.toml and LICENSES/.

Mono Labs R&D LLC
28 Geary St STE 650, Suite 568
San Francisco, CA 94108
legal@mono-labs.org

## Which licence covers what

[REUSE.toml](REUSE.toml) says which licence applies to each path. The licence
texts are in [LICENSES/](LICENSES/). In short:

- **Source code of the node and its tools:** AGPL-3.0-only, with the additional
  terms in [ADDITIONAL_TERMS.md](ADDITIONAL_TERMS.md).
- **Standalone cryptographic crates** (`heartwood-primitives`,
  `heartwood-crypto`, `heartwood-keystore`, `heartwood-memlock`), the tools that
  use only those crates, the test vectors, the fuzz seeds, the devnet fixtures
  and the banned-words list: Apache-2.0.
- **Documentation and governance text:** CC-BY-4.0.
- **Brand assets:** all rights reserved. This means the logos, wordmarks, app
  icons, banners, social images, avatars and roots artwork. See
  `LICENSES/LicenseRef-MonoLabs-AllRightsReserved.txt` and
  [TRADEMARK.md](TRADEMARK.md). The code around these files keeps its own
  licence.
- **Third-party material:** it keeps its own licence and copyright notice. See
  [NOTICE](NOTICE) and the files themselves. `vendor/` holds third-party crates
  that are not changed.

The names IceRoot, Heartwood, Heartwood Core, ROOT and Seedbed are trademarks of
Mono Labs R&D LLC. See [TRADEMARK.md](TRADEMARK.md).
