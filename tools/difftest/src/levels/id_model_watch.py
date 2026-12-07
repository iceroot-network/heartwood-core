#!/usr/bin/env python3
"""The watcher of an `id-model` run: it says how far the run got when the run is stopped.

The runner (`id_model_progress.rs`) starts this process and writes to its stdin, one line each:

    S <sequences done> <differences so far>     after every sequence
    done                                        when the run ends by itself (a result or an error)

If the runner is stopped (a signal such as the SIGTERM of `timeout`, which the runner cannot catch
without unsafe code or another crate), its pipe closes with no `done`, or this process is signalled
in the same group: either way it writes one last line to stderr and exits.  Standard library only.
"""

import os
import signal
import sys

state = {"sequences": 0, "differences": 0, "reported": False}


def report(*_ignored):
    if not state["reported"]:
        state["reported"] = True
        sys.stderr.write(
            "id-model: STOPPED after %d sequences, %d differences so far\n"
            % (state["sequences"], state["differences"])
        )
        sys.stderr.flush()
    os._exit(0)


def main():
    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        signal.signal(getattr(signal, name), report)
    for line in sys.stdin:
        parts = line.split()
        if parts == ["done"]:
            os._exit(0)
        if len(parts) == 3 and parts[0] == "S":
            try:
                state["sequences"] = int(parts[1])
                state["differences"] = int(parts[2])
            except ValueError:
                pass
    # the pipe closed without `done`: the runner was stopped
    report()


main()
