#!/usr/bin/env bash
# Unit tests, the candidate vectors, the signed vectors, the coverage map, the audit of the decode bounds, the worked examples and the two
# independent readings.
#
# AC_VECTORS_NO_STANDIN=1 bash run-tests.sh   the same without the stand-in invalid-signature records: the vectors are written
#                                             to a scratch set without them, the checks read that set, and what needs the left-out
#                                             records is reported as skipped (see vectors/ac/README.md)
set -euo pipefail
cd "$(dirname "$0")"
VEC=""
if [ "${AC_VECTORS_NO_STANDIN:-}" = "1" ]; then
  VEC="$(mktemp -d "${TMPDIR:-/tmp}/ac-vectors-no-standin.XXXXXX")"
  trap 'rm -rf "$VEC"' EXIT
  python3 -B -m seedbed vectors --out "$VEC"
  export AC_VECTORS_DIR="$VEC"
fi
python3 -B -m unittest discover -s tests -t . -v 2>&1 | grep -E "skipped|^Ran|^OK|^FAILED|ERROR|FAIL"
if [ -n "$VEC" ]; then python3 -B -m seedbed vectors --check "$VEC"; else python3 -B -m seedbed vectors --check; fi
# the signed set (vectors/ac-signed) against the generator, its committed fixture and the committed vectors/ac it is the twin
# of: offline, no signing tool (the signatures themselves are checked by `make-signed-vectors.sh verify` and by the node's test)
if [ -f ../../vectors/ac-signed/manifest.json ]; then python3 -B -m seedbed vectors --signed --check; fi
python3 -B -m seedbed coverage
# the audit of the decode bounds, strict reading: its totals, any line that names a gap, the bounds declared open and their
# count, and its exit status: 0, or 3 when the only bounds that lack a record are declared open (they are printed, and a unit
# test holds their exact set); a bound that lacks a record and is not declared open fails the run
AUDIT_OUT="$(mktemp "${TMPDIR:-/tmp}/ac-bounds-audit.XXXXXX")"
python3 -B -m seedbed bounds-audit > "$AUDIT_OUT" && AUDIT_RC=0 || AUDIT_RC=$?
grep -E "UNCOVERED|strict OPEN|^(OPEN|open:|STALE|MISSING IN THE MODEL|NOT FOUND IN THE SPECIFICATION|DISAGREEMENT|NOT CONSTRUCTIBLE|strict reading|loose reading|read |bounds audit)" "$AUDIT_OUT" || true
rm -f "$AUDIT_OUT"
[ "$AUDIT_RC" = 0 ] || [ "$AUDIT_RC" = 3 ]
if [ -f ../../docs/spec/assets.md ]; then python3 -B -m seedbed examples check; fi
python3 -B indep/check_a.py | grep '^class'
python3 -B indep/check_b.py | grep -E '^(class|apply|replay|setup)'
python3 -B indep/check_c.py
python3 -B indep/check_examples.py | grep -E '^(block|summary)'
if [ -n "$VEC" ]; then
  echo "skipped: the campaign's expected-outcome table finds its evidence in the full set of vectors (AC_VECTORS_NO_STANDIN=1)"
elif [ ! -f ../campaign/ac/build_expected.py ]; then
  # the expected-outcome table needs the campaign tools (tools/campaign/ac), which a tree may not carry
  echo "skipped: the campaign's expected-outcome table needs tools/campaign/ac, which this tree does not have"
else
  python3 -B ../campaign/ac/build_expected.py --check
  python3 -B ../campaign/ac/check_expected.py
  (cd ../campaign/ac && python3 -B -m unittest test_check_expected)
fi
