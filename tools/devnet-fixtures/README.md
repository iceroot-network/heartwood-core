# Development seed fixture

`devnet-seeds.json` holds the 32-byte seeds of the keys of every development network: three allocation accounts and,
for each of 53 validators, an account key, a consensus key and a node key. They are derived from the public phrase in
`devnet-phrase.txt` by the derivation of `tools/idref/idref/derive.py` (BIP-39, then HMAC-SHA-512 hardened steps).

These keys are public. No network that holds value may use them: `genesis assemble` refuses a distribution genesis that
contains one. The layout of the fixture and the paths are the generator's and are not consensus.
