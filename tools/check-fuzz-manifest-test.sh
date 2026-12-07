#!/usr/bin/env bash
# check-fuzz-manifest-test.sh: the cases of tools/check-fuzz-manifest.sh on a scratch workspace (no build).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf -- "${W:?}"' EXIT
fail=0
mk() {  # a fuzz package: $1 = target files (names), $2 = [[bin]] entries as name=path words
  rm -rf -- "${W:?}/ws"; mkdir -p "$W/ws/fuzz/fuzz_targets"
  local f e
  for f in $1; do touch "$W/ws/fuzz/fuzz_targets/$f.rs"; done
  { printf '[package]\nname = "f"\nversion = "0.0.0"\n'
    for e in $2; do printf '[[bin]]\nname = "%s"\npath = "%s"\n' "${e%%=*}" "${e#*=}"; done; } > "$W/ws/fuzz/Cargo.toml"
}
run() { bash "$HERE/check-fuzz-manifest.sh" "$W/ws" > "$W/out" 2>&1; echo $?; }
expect() {  # expect WANT NAME [TEXT that the output names]
  local got; got=$(run)
  if [ "$got" = "$1" ] && { [ -z "${3:-}" ] || grep -q -- "$3" "$W/out"; }; then echo "ok $2"
  else echo "NOT OK $2 (exit $got, want $1)"; cat "$W/out"; fail=1; fi
}
mk "a b" "a=fuzz_targets/a.rs b=fuzz_targets/b.rs";                  expect 0 "each file has its entry"
mk "" "";                                                           expect 0 "no files and no entries"
mk "a b" "a=fuzz_targets/a.rs";                                     expect 1 "a file without an entry fails" "fuzz/fuzz_targets/b.rs"
mk "a" "a=fuzz_targets/a.rs b=fuzz_targets/b.rs";                    expect 1 "an entry without a file fails" "\[\[bin\]\] b"
mk "a" "a=fuzz_targets/a.rs a2=fuzz_targets/a.rs";                   expect 1 "two entries for one file fail" "a, a2"
mk "a b" "a=fuzz_targets/a.rs b=./fuzz_targets/b.rs";                expect 0 "a path written with ./ is the same path"
mk "a b" "a=fuzz_targets/a.rs b=fuzz_targets/a.rs";                  expect 1 "an entry that names another file's path leaves its own file without one" "fuzz/fuzz_targets/b.rs"
mk "a" "a=fuzz_targets/a.rs"; printf '[[bin]]\nname = "c"\n' >> "$W/ws/fuzz/Cargo.toml"; expect 1 "an entry without a path fails" "\[\[bin\]\] c"
exit $fail
