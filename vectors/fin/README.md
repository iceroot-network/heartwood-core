# Stored chains of the finality release

`genesis/<chain>.json` and `chains/<chain>.json`, in the form of `vectors/id` (see its README). The rounds of
these chains are counted by slot (`finality.roundsBySlot` from height 1, the genesis block in slot 0).

| Chain | What it holds |
|---|---|
| `slots` | 4 rounds, 149 blocks after the genesis block: validators down for stretches of slots, round 3 with no block, votes that move the ranking, consensus-key updates |

Made by `difftest fin-lockstep write` from `tools/difftest/chains/<chain>.json` (the rules model leading, the
state machine following); see `tools/difftest/FIN-HARNESS.md`. A chain is a vector made once: signatures are
hedged, so making it again gives another chain of the same structure. These files are read by the route corpus
(`tools/difftest/api-corpus-v2/slots*.jsonl`), not by the vector manifest of `vectors/id`.
