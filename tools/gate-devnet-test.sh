#!/usr/bin/env bash
# gate-devnet-test.sh: the launcher's own tests (tools/gate_devnet_test.py) and those of the endpoint stand-in
# (tools/gate_endpoint_test.py). They start no devnet, no node and no indexer; the processes are `sleep` programs
# and, for the stand-in, the stand-in itself on loopback in front of a fake upstream the test starts.
#
#   tools/gate-devnet-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
python3 -W error -B "$here/gate_devnet_test.py"
exec python3 -W error -B "$here/gate_endpoint_test.py"
