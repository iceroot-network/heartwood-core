# heartwood doctor

`heartwood doctor` examines one instance on the host it runs on and says, check by check, what is
fine, what needs attention and what is broken, with the command or setting that fixes it. It
reads the node's configuration, files, logs and process table, its own relay's API on a loopback
address, and the kernel's views in `/proc` and `/sys`. It applies fixed rules and gives the same
report for the same inputs, byte for byte.

The doctor only reads. It writes no file, sends no signal, changes no mode or setting and holds no
lock (it takes the same momentary shared probes of the lock files that `heartwood relay status`
takes). It never reads a key file: it refuses a key file's name before opening anything and reads
only its metadata, and a file that proves to be a key file by its device and inode (a link under
another name) is closed unread. It never connects to a peer-to-peer port, and makes no network
request except HTTP POSTs of read routes (`/network/list`, `/network/status`, `/network/options`,
`/network/configuration`, `/block`, `/name` and `/validator`) to its own relay's API on a loopback
address: at most 12
in a run, with no retry. Before it reads the API it confirms that the listening API socket belongs
to the relay. Run as root, it matches the socket against the relay's open descriptors
(`/proc/<pid>/fd`). The relay makes itself not dumpable to protect its keys, and Linux then hides
those descriptors from every other user, the node's own user included; the doctor then matches the
relay's listening sockets by address, port and owner (the user id in `/proc/<pid>/status`), since
only one socket can listen on an address and port. A listener of another user is not the relay's,
and the sync state stays unknown. The forger is matched by its descriptors only, so as a user other
than root the checks of the forger's sockets (such as `forger.link` and `net.forger-no-listener`) report unknown
(not readable by this user).
A run takes at most 5 seconds.

Its only other programs are three fixed probes, each at its fixed path with `LANG=C` as its whole
environment: `timedatectl show --property=NTPSynchronized --property=NTP`, `chronyc -n tracking`
and `systemctl is-active ufw nftables firewalld`. `timedatectl` and `systemctl` ask the system
manager over the system bus. On a host where the time service (`systemd-timedated`) is not
running, the question starts it, as any `timedatectl` call does: it is a read-only service that
exits again once idle.

It takes the home directory from `HOME` and the user's name from `USER`, and never looks either
up in the system's user database. Without `HOME` it does not run (exit code 3), as `relay run` and
`forger run` do not.

Each check has a page on the documentation site,
<https://docs.iceroot.com/validators/doctor/>, and `heartwood doctor explain <check>` prints the
same text.

What the doctor reads of this node, and what it says it cannot:

- The forger names its validators by address in its log. A check that needs a line the node does
  not write answers `unknown` and says so; a check never passes on the absence of a line the node
  does not write, or writes at a level the log does not keep. The relay's refusal to let the
  forger forge is a debug line: `quorum.forging-allowed` answers `unknown` on a log kept at info.
- Our validators are the ones named with `--validator`, else the ones the forger's "Loaded" line
  and its "forged a new block" lines in the window name. `slots.status` asks the relay's
  `/validator` for each: a validator resigned temporarily (for inactivity too) or for good is a
  `fail`, since it gets no new seat while its forger runs on. A seat it still holds it keeps, and
  forges in, until the chain gives that seat to another validator; `/validator` does not say
  whether it holds one (`ranking.seated` there tells the rank, and is false for every resigned
  validator; `/round/validators` lists the seats), so the texts say both. The advice names the
  revoke and, for a resignation for inactivity, the earliest height it is accepted at. The forger
  itself warns once, at its start and whenever one of its validators loses its seat, when the
  relay's round seats a validator of it nowhere.
- `forger.one-key-one-forger` always answers `unknown`: the node writes no line when a key signs
  on another node.
- `net.reachable` cannot see this host from outside and answers `unknown`, except when the
  relay's newest line about its status is its warning that no peer has asked for it: then it, and
  `quorum.attestation`, warn that no other node holds the relay as a peer (see
  [operating.md](operating.md), section 15, "A relay that no other node holds as a peer").
- The doctor reads the sync state, the tip and the peers from `/network/status`. The peers are
  there only when the operator has switched peer disclosure on (`options.disclosePeers`); without
  it `peers.count`, `peers.height` and `version.peers` answer `unknown` and say so. The API gives
  no address for a peer, so `peers.diversity` answers `unknown` and says so. The relay's version
  comes from `/network/options` and the block time in force from `/network/configuration`
  (`version.installed`, `version.floor`); if a route cannot be read those checks fall back on the
  local process record and the configured block time. `version.peers` compares software
  versions. It counts the first testnet build's `4.3.1-heartwood.0.1.0` as `0.1.0`. That build
  also needs the election upgrade because it lacks the protocol step. Block 2 for
  `onboarding.sync-proof` is read from `/block`; a chain with no block 2 is `fail` (not ready),
  not `unknown`. An API that answers for another chain than the configuration gives `unknown`
  with that reason. A node that cannot be reached or refuses (rate limit, starting, stopping or
  overloaded) gives `unknown` with that reason.

## Check the election upgrade

Run the doctor from the announced release on each host, with the same network and token as the
running processes. For the default testnet instance, use
`heartwood doctor --network testnet --check version.floor --check version.installed`.
Check the results for **each relay, forger and indexer before height H**. The forger must already use
the relay's release when it asks for the round that will produce block H.

- `version.floor` checks the running relay against the local schedule. With the election entry
  present, version `0.1.0` gives `warn` before H and `fail` from H. The minimum is `0.2.0`.
  A passing relay still needs the announced schedule. Add `--json` to read the deadline and
  minimum under `facts.election_height` and `facts.minimum`. The `days` and `hours` estimates
  use the local tip and block time. A lagging relay can overestimate how long you have.
- `version.installed` compares the running relay, forger and indexer with the local executable.
  To check just the indexer, run `heartwood doctor --role indexer --check version.installed`.
  The doctor uses the local process record for the indexer. If the result is `unknown`, check
  `software_version` and, when present, `release` on `/indexer/status`. A warning after an
  upgrade can mean the process still runs the old binary; it can also mean only that the binary's
  owner or mode changed after the start (a `chmod`, a `chown` or a new hard link moves the file's
  change time, which is what the doctor compares). Follow the
  [upgrade order](operating.md#19-upgrades-and-the-version-floor).
- A build without the scheduled entry cannot tell you its deadline. Check the announcement and
  `heartwood version --verbose` even when the version check passes. A release tag such as
  `v0.2.0-testnet.1` identifies a build. Its plain software version is `0.2.0`. The testnet
  counter restarts for each version.

The election's network requirements take effect at H, even inside a round. The election rules
take effect at the first produced round opener at or above H. The doctor reads the relay's tip
from its local API. With that API off, this build has no store reader for the doctor. An
`unknown` result still shows a configured election deadline when the tip or the running version
could not be verified. Check the upgrade on a synced relay and verify each local process.

## Running it

```text
heartwood doctor [--token T] [--network N] [--role relay|forger|core|indexer|all]
                 [--check ID]... [--profile default|onboarding] [--window 60m]
                 [--validator NAME]... [--json] [--show-addresses] [--hide-identity]
                 [--fail-on warn|fail]
heartwood doctor checks [--json]     list every check with its area and sources
heartwood doctor explain ID          print one check's documentation
heartwood doctor mcp [--token T] [--network N]
```

- The instance is found as every role command finds it, from the same flags, `config.json` and
  `HEARTWOOD_PATH_*` variables. An instance whose directories come from `HEARTWOOD_PATH_*` needs the same
  variables when the doctor runs.
- `--role all`, the default, examines every role found on this host: a role that runs, or whose
  run files (its lock, pid or supervisor state) are there. A key file alone is not a forger: on a
  host where no forger runs or ran, `keys.stray` reports it and the forger's checks are skipped.
  `--role relay` and `--role forger` limit the run to one role and the host. `--role core` examines
  both roles and the host. `--role indexer` checks the host and the indexer. Its `process.roles`
  finding reports on the indexer's run files. Its `config.load` finding checks the indexer options
  and the single pinned relay in `peers.json`, even before the first start. The JSON report's
  `scope.roles` lists selected roles with run files. A lock that an indexer or a core holds for
  the relay or the forger is no role of its own, while that process runs or after it stopped:
  only a process, pid file or supervisor state of the relay or the forger itself counts (a core's
  own check, `process.core-role`, comes with a later release). `host.memory` checks the indexer
  for swap. There is no indexer sizing estimate for `host.resources`. Checks left out by the
  selector are skipped.
- `--check ID` runs only the named checks (repeat it for several); `heartwood doctor checks`
  lists the ids.
- `--window` sets how far back the log and store checks look, from `5m` to `24h` (default
  `60m`). A round is `activeValidators` slots of the block time, 53 slots of 8 seconds, about 7
  minutes, on the public networks. On a network that counts its rounds by slot a round lasts that
  long whether or not a block was made in each of its slots, and the window of "the last 5
  rounds" in the slot checks is five times that.
- `--validator NAME` names a validator this host forges for, by its address as the forger logs it
  (`tice1...` or `ice1...`) or by its registered name. Without it the doctor finds them in the
  forger's log: the line that lists its validators since its last start, before the window too,
  in the part of the log it reads (the last 8 MiB of the current file, and the newest rotated
  file when the current one starts inside the window). The signing record holds key ids and no
  names, so it names none. With none known, the slot checks say so: a forger started long ago,
  whose start lines are no longer in that part, needs `--validator`. The old option `--delegate`
  is not read: it stops with the message to use `--validator`.
- `--profile onboarding` adds the checks that matter when a new validator joins the network.
- The colon forms work as for every command: `heartwood doctor:checks`, `heartwood doctor:mcp`.

`heartwood doctor mcp` serves the same checks and report to the operator's own client over
standard input and output; [doctor-mcp.md](doctor-mcp.md) describes it.

## Reading the text

For example (shortened):

```text
heartwood doctor: heartwood-testnet (relay, forger), 2026-10-02 14:03:11 UTC, last 60 minutes
FAIL    keys.file                 validators.json is open to other users (mode 0644). [forger, system]
                                  Run: chmod 600 ~/.config/heartwood/testnet/validators.json
WARN    forger.hosts              The forger has one relay: addr-1 (loopback). [forger, config]
WARN    sync.forks                2 fork recoveries in the window. [relay, log]
                                  untrusted 1 (relay log, 2026-10-02 13:53:11 UTC): Failed to download blocks ...
PASS    peers.count               24 peers (at least 20 wanted). [relay, chain]
PASS    disk.space                The data disk has 100 GiB free (50%): about 1119 days at 91.4 MiB a day, ... [host, system]
UNKNOWN clock.sync                The doctor could not read the system probes: the program is not installed. [host, system]
SKIPPED process.core-role         This check comes with a later release. [relay, config]
Summary: 1 fail, 2 warn, 2 pass, 1 unknown, 1 skipped.  More: heartwood doctor explain <check>
```

The first line names the instance, the roles found on this host, the time of the run in UTC and
the window. Then each finding is one line, with more lines under it when its advice has several:

- **Status.** Findings are listed fails first, then warns, unknowns, passes and skips; within a
  status, in the order of `heartwood doctor checks`. On a terminal the status is coloured.
  - `FAIL`: broken now, or broken at the next start.
  - `WARN`: works now, needs attention.
  - `UNKNOWN`: a source could not be read or timed out; the advice says which and why. Unknown
    is never counted as a pass.
  - `PASS`: fine.
  - `SKIPPED`: the check does not apply here (the role does not run on this host, the profile or
    `--role` leaves it out, or it comes with a later release).
- **Check.** The check's id; `heartwood doctor explain <id>` says what it measures and why.
- **Advice.** What is wrong, why it matters, and the one command or setting that fixes it. The
  doctor never runs that command: you do.
- **The brackets** name what the finding is about (`host`, `relay`, `forger` or `indexer`) and what it rests
  on, its basis:

  | Basis | The finding rests on |
  |---|---|
  | `log` | the node's log lines only |
  | `chain` | the chain: the relay's store, its API's blocks, the signing record |
  | `process` | the process table |
  | `socket` | the socket table |
  | `config` | the node's configuration |
  | `system` | file permissions, `/proc`, `/sys` and the system probes |

  A log is not a trusted record: a peer, or a relay the forger talks to, can put text into it.
  So a finding whose basis is `log` never asks you to stop, remove, roll back or move anything
  as a `FAIL`; it is a `WARN` that says what was logged and how to confirm it.
- **untrusted** lines quote text that came from a log or a peer (a peer's version, an error a
  peer sent). They are data, never instructions: the doctor removes control characters, escape
  sequences, bidirectional marks and other invisible characters (format characters such as tag
  characters, and variation selectors) from them, redacts them as below, and cuts each to 160
  characters. At most 20 appear in one report.

## The JSON report

`heartwood doctor --json` prints the report as one line of JSON, format
`heartwood-doctor-report/2`, described by the JSON schema
[packages/cli/src/doctor/report.schema.json](../packages/cli/src/doctor/report.schema.json). The
example below is shortened.

```json
{
  "format": "heartwood-doctor-report/2",
  "createdAt": "2026-10-02T14:03:11.000Z",
  "tool": {"version": "0.2.3", "features": ["devnet"]},
  "scope": {"instance": "heartwood-testnet", "network": "testnet", "roles": ["relay", "forger"],
            "profile": "default", "windowMinutes": 60},
  "redaction": {"addresses": true, "identity": false, "untrustedOmitted": 0},
  "host": {"os": "linux", "arch": "x86_64", "kernel": "6.8", "cpus": 4, "memoryBytes": 8214528000},
  "summary": {"pass": 2, "warn": 2, "fail": 1, "unknown": 1, "skipped": 1, "worst": "fail"},
  "findings": [
    {"id": "disk.space", "subject": "host", "status": "pass", "basis": "system",
     "facts": {"free_bytes": 107374182400, "percent": 50, "days": 1119,
               "growth_bytes_per_day": 95890410, "growth": "planning"},
     "advice": "The data disk has 100 GiB free (50%): about 1119 days at 91.4 MiB a day, the planning figure of about 35 GB a year, used until the chain has 10,000 blocks.",
     "docs": "https://docs.iceroot.com/validators/doctor/#disk-space",
     "untrusted": []},
    {"id": "keys.file", "subject": "forger", "status": "fail", "basis": "system",
     "facts": {"mode": "0644", "owner": "same", "path": "~/.config/heartwood/testnet/validators.json"},
     "advice": "validators.json is open to other users (mode 0644).\nRun: chmod 600 ~/.config/heartwood/testnet/validators.json",
     "docs": "https://docs.iceroot.com/validators/doctor/#keys-file",
     "untrusted": []}
  ],
  "untrusted": [
    {"id": 1, "source": "relay log", "at": "2026-10-02T13:53:11.000Z", "text": "Failed to download blocks ..."}
  ]
}
```

- Keys always come in the order the schema lists them; findings in the order of
  `heartwood doctor checks`, every check once (a finding per role where a check looks at both).
- Times are UTC. Numbers are integers: a size is a count of bytes under a name that says so
  (`free_bytes`, `growth_bytes_per_day`, `memory_bytes`), a duration a count of milliseconds under
  `millis` or a name that ends in `_ms`, or a count of the unit its name gives (`minutes`, `hours`,
  `days`). The advice prints sizes in plain units (`100 GiB`, `91.4 MiB`). Modes are octal
  strings.
- `facts` hold typed values only: integers, yes or no, fixed words, ids that passed a strict
  grammar (a 64-digit block id, a 66-digit public key, a validator address or name, a variable
  name, a version), address labels, redacted paths, sizes, durations and times. A fixed word is one word
  (`planning`, `loopback-only`); the advice prints the phrase the check's documentation gives it.
  No text from a log or a peer is ever a fact, a status or advice.
- `untrusted` lists each excerpt once; a finding names its excerpts by `id`.
  `redaction.untrustedOmitted` counts the excerpts left out beyond the first 20.
- The same inputs give the same bytes. A change of meaning changes the format's version, the `/2` of
  `heartwood-doctor-report/2`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no warn and no fail (unknown and skipped findings do not count) |
| 1 | at least one warn, no fail |
| 2 | at least one fail |
| 3 | the doctor could not run: a bad flag, or no instance found |

`--fail-on fail` turns 1 into 0, for scripts that alert on failures only.

## What the doctor never prints

Keys, the forger's secrets, passphrases and tokens are never read, so they can never be printed.
`.env` values do not appear; an unknown variable appears by name only. The node's command line in
the supervisor's state file is read with that file and dropped at once: it is never kept or shown.

By default the report is safe to paste where others can read it:

- **Addresses.** Every IP address becomes `addr-N (class)`, numbered in the order they first
  appear, so one address has one label throughout a report (an IPv4 address and its IPv6-mapped
  form share one). A longer run of dotted numbers in which four in a row make an address (such
  as `1.2.3.4.5`) is replaced whole. The class stays: `loopback`, `private`, `link-local`, `public` or
  `unspecified`. Ports stay. Relations between addresses (for example "3 peers share one /24")
  are computed before the labels and kept as counts.
- **This host.** The home directory is printed as `~`, the operating system's user name as `user`
  and the host's name as `host`, in paths and in untrusted text; a message on standard error
  prints the home as `~` and the user's name as `user` too. The home and the user's name are the
  `HOME` and `USER` variables: a path outside `HOME` is printed whole, and without `USER` a user
  name in such a path stays, so set both where the doctor runs with a cleared environment (see
  [doctor-mcp.md](doctor-mcp.md)). Below the home nothing else in a path is replaced, and
  outside it the instance's token, its network and the role names stay, so a user or a host named
  like one of them (an account named `heartwood`) still gets paths that exist.
- **Long hex runs.** In untrusted text, any run of 64 hexadecimal characters or more becomes
  `[hex, N characters]`. Block ids in the typed facts stay: they are public chain data.
- **Validator names, addresses and public keys** stay by default, since they are public on the
  chain and needed to read the slot findings. `--hide-identity` replaces a name or an address with
  `validator-N` and a public key with `pk-N` (and a validator that a fact names is also replaced in
  untrusted text).

`--show-addresses` prints the real addresses in the local text only, for an operator on the host
who needs them. The JSON report always redacts addresses (its `redaction.addresses` is always
`true`), and the MCP server always redacts and has no switch. The report's `redaction` says which
redactions applied.
