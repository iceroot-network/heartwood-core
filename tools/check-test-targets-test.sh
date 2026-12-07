#!/usr/bin/env bash
# check-test-targets-test.sh: the cases of tools/check-test-targets.sh on a scratch workspace (no build).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf -- "${W:?}"' EXIT
fail=0
mk() {  # a workspace with one crate "c": $1 = autotests line ("" or "autotests = false"), $2 = [[test]] names
  rm -rf -- "${W:?}/ws"; mkdir -p "$W/ws/c/tests" "$W/ws/tools"
  printf '[workspace]\nmembers = ["c"]\n' > "$W/ws/Cargo.toml"
  { printf '[package]\nname = "c"\nversion = "0.1.0"\n%s\n' "$1"; for t in $2; do printf '[[test]]\nname = "%s"\n' "$t"; done; } > "$W/ws/c/Cargo.toml"
  printf '# list\n' > "$W/ws/tools/test-targets-excluded.txt"
}
run() { bash "$HERE/check-test-targets.sh" "$W/ws" > "$W/out" 2>&1; echo $?; }
expect() { local want=$1 name=$2 got; got=$(run); if [ "$got" = "$want" ]; then echo "ok $name"; else echo "NOT OK $name (exit $got, want $want)"; cat "$W/out"; fail=1; fi; }
mk "" ""; touch "$W/ws/c/tests/a.rs";                                          expect 0 "autotests on builds every file"
mk "autotests = false" "a"; touch "$W/ws/c/tests/a.rs";                         expect 0 "a [[test]] entry builds the file"
mk "autotests = false" "a"; touch "$W/ws/c/tests/a.rs" "$W/ws/c/tests/b.rs";    expect 1 "an orphan file fails"
mk "autotests = false" "a"; printf 'mod common;\n' > "$W/ws/c/tests/a.rs"; touch "$W/ws/c/tests/common.rs"; expect 0 "a file used as a module passes"
mk "autotests = false" "a"; touch "$W/ws/c/tests/a.rs" "$W/ws/c/tests/b.rs"; printf 'c/tests/b.rs\twaits for its group\n' >> "$W/ws/tools/test-targets-excluded.txt"; expect 0 "an orphan named with a reason passes"
mk "autotests = false" "a"; touch "$W/ws/c/tests/a.rs" "$W/ws/c/tests/b.rs"; printf 'c/tests/b.rs\n' >> "$W/ws/tools/test-targets-excluded.txt"; expect 1 "a listed file without a reason fails"
mk "autotests = false" "a"; touch "$W/ws/c/tests/a.rs"; printf 'c/tests/a.rs\tstale\n' >> "$W/ws/tools/test-targets-excluded.txt"; expect 1 "a listed file that a target builds fails"
mk "" ""; touch "$W/ws/c/tests/a.rs"; printf 'c/tests/gone.rs\tstale\n' >> "$W/ws/tools/test-targets-excluded.txt"; expect 1 "a listed file that does not exist fails"
exit $fail
