# Route corpus

The queries that `difftest api compare` sends to two nodes, one JSON file per route group. Each file is an array of `{"name", "method", "path", "query", "body"?}` cases; the answers are judged as the harness's `api` module describes.

## Facts and conditions

`00-facts.json` and `01-facts-pq.json` bind the variables the other cases use from the control node's answers (a transaction, a wallet, a block, a rotation, a second key, the first and last block of version 1). A variable that is not bound skips the cases that use it, and the report counts them. A case can also name a condition that must hold (`when`) or must not (`unless`): `NAME` (the variable is bound) or `NAME=VALUE` (it is bound to that value). `pqChain` is bound to 4 where a milestone lists transaction version 4 (`pqChain=4`), which sends the submissions of version 3 to a chain without it and their version 4 counterparts (`submit/v4-*`) and the cases of `pq.json` to a chain with it.

`pq.json` holds the cases of the new formats: wallets by address and by a key of 3,904 digits after a rotation, the transactions of an ML-DSA sender, version 4 transactions and blocks of version 1 as resources and raw, and version 4 submissions that the pool refuses. A valid, signed submission cannot be written down in advance (it names the sender's next nonce and signs for the chain): the corpus runs of the plans post thousands of them to both nodes.

`difftest api compare --left URL --right URL --out DIR [--free-place ADDRESS]...` leaves the place of the named wallets free inside a tie of a listing: a node that refuses a transaction of a wallet re-indexes the wallet (the reference does, Heartwood does not), which moves it inside a tie.
