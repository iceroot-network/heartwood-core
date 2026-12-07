#!/usr/bin/env bash
# check-lines-compiled-test.sh: tools/check-lines-compiled.sh on a scratch workspace (two small crates, built with cargo check).
#
#   tools/check-lines-compiled-test.sh
#
# The scratch workspace holds copies of the two scripts, the crates packages/crypto and
# packages/kernel (their src/ are lines of the counter's table) and a crate outside the table,
# vendor/scratch-helper-0.0.0, whose macros write a `mod`, a `mod` with a `#[path]` and an
# `include!`: what the counter cannot read from the text of packages/crypto. packages/crypto
# depends on it, so it stands as a vendored crate, with its record in vendor/CRATES.txt and
# vendor/MANIFEST.sha256. The lists of the check's copy start empty, but for that crate in the list
# of crates outside the table. The cases of the sources use a crate beside the scratch workspace,
# by a path and as a git repository of the scratch directory, fetched into a cargo home there (no
# network). The cases of the procedural macros serve a macro for crates.io from a directory of the
# scratch directory (source replacement in the scratch workspace's .cargo/config.toml; cargo keeps
# the crates.io source for the package, and nothing is fetched).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
command -v tokei >/dev/null || { echo "check-lines-compiled-test: tokei is not installed, nothing checked"; exit 0; }
W=$(mktemp -d)
trap 'rm -rf -- "${W:?}"' EXIT
fail=0
C=$W/ws/packages/crypto
S=$C/src
K=$W/ws/packages/kernel
H=$W/ws/vendor/scratch-helper-0.0.0
lines() {  # lines PREFIX N: N code lines
  local i; for ((i = 1; i <= $2; i++)); do echo "pub const $1$i: u8 = 0;"; done
}
fresh() {  # the workspace with an empty packages/crypto; the lists of the check's copy are empty
  rm -rf -- "${W:?}/ws" "${W:?}/outside" "${W:?}/registry"; mkdir -p "$W/ws/tools" "$S" "$H/src" "$K/src"
  cp "$HERE/check-lines.sh" "$HERE/check-lines-compiled.sh" "$W/ws/tools/"
  local list
  for list in data-files optional-data outside-files unread-files unjudged-crates build-scripts other-sources proc-macro-crates proc-macros; do
    sed -i "/# $list-begin\$/,/# $list-end\$/{//!d}" "$W/ws/tools/check-lines-compiled.sh"
  done
  unjudged vendor/scratch-helper-0.0.0 vendored
  printf '[workspace]\nmembers = ["packages/crypto", "packages/kernel"]\nexclude = ["vendor"]\nresolver = "2"\n' > "$W/ws/Cargo.toml"
  printf '[package]\nname = "scratch-helper"\nversion = "0.0.0"\nedition = "2021"\n' > "$H/Cargo.toml"
  cp -- "$H/Cargo.toml" "$H/Cargo.toml.orig"
  cat > "$H/src/lib.rs" <<'RS'
#[macro_export]
macro_rules! decl {
    ($n:ident) => {
        mod $n;
    };
}
#[macro_export]
macro_rules! decl_at {
    ($p:literal, $n:ident) => {
        #[path = $p]
        mod $n;
    };
}
#[macro_export]
macro_rules! pull {
    ($p:literal) => {
        include!($p);
    };
}
RS
  seal
  printf '[package]\nname = "scratch-crypto"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\nscratch-helper = { path = "../../vendor/scratch-helper-0.0.0" }\n' > "$C/Cargo.toml"
  printf '[package]\nname = "scratch-kernel"\nversion = "0.0.0"\nedition = "2021"\n' > "$K/Cargo.toml"
  { lines k 2; printf 'mod shared;\n'; } > "$K/src/lib.rs"; lines s 3 > "$K/src/shared.rs"
}
entry() {  # entry LIST PATH: PATH joins a list of the scratch copy of the check (data-files, ...)
  sed -i "s|^    # $1-begin\$|&\n    \"$2\": \"scratch\",|" "$W/ws/tools/check-lines-compiled.sh"
}
unjudged() {  # unjudged PATH KIND: PATH joins the list of crates outside the table, with its kind
  sed -i "s|^    # unjudged-crates-begin\$|&\n    \"$1\": (\"$2\", \"scratch\"),|" "$W/ws/tools/check-lines-compiled.sh"
}
seal() {  # vendor/CRATES.txt and vendor/MANIFEST.sha256 of the scratch workspace, from what vendor/ holds
  ( cd "$W/ws/vendor" && for d in */; do d=${d%/}; printf '%s %s 0\n' "${d%-*}" "${d##*-}"; done > CRATES.txt &&
    find */ -type f | LC_ALL=C sort | xargs sha256sum > MANIFEST.sha256 )
}
crate() {  # crate DIR NAME: a crate of the scratch workspace with two lines of code
  mkdir -p "$W/ws/$1/src"; lines e 2 > "$W/ws/$1/src/lib.rs"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n' "$2" > "$W/ws/$1/Cargo.toml"
}
outside() { entry outside-files "$1"; }  # outside PATH: a file that a crate outside the table compiles
data() { entry data-files "$1"; }  # data PATH: a data file
run() {  # run WANT-EXIT TEXT NAME: the check's exit status and a text of its output
  local out rc
  out=$(CARGO_TARGET_DIR="$W/target" bash "$W/ws/tools/check-lines-compiled.sh" --offline 2>&1); rc=$?
  last=$out
  if [ "$rc" -eq "$1" ] && grep -qF -- "$2" <<<"$out"; then echo "ok $3"
  else echo "NOT OK $3 (exit $rc)"; printf '%s\n' "$out" | sed 's/^/    /'; fail=1; fi
}
has() {  # has TEXT NAME: a text of the output of the last run
  if grep -qF -- "$1" <<<"$last"; then echo "ok $2"
  else echo "NOT OK $2"; printf '%s\n' "$last" | sed 's/^/    /'; fail=1; fi
}
far() {  # far: the crate scratch-far outside the scratch workspace, a git repository of one commit
  mkdir -p "$W/outside/far/src"; lines f 2 > "$W/outside/far/src/lib.rs"
  printf '[package]\nname = "scratch-far"\nversion = "0.0.0"\nedition = "2021"\n' > "$W/outside/far/Cargo.toml"
  git -C "$W/outside/far" init -q && git -C "$W/outside/far" add -A &&
    git -C "$W/outside/far" -c user.name=fixture -c user.email=fixture@invalid -c commit.gpgsign=false commit -qm far
}
macro_crate() {  # macro_crate DIR NAME VERSION: a procedural-macro crate in DIR
  mkdir -p "$1/src"
  printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n\n[lib]\nproc-macro = true\n' "$2" "$3" > "$1/Cargo.toml"
  printf 'use proc_macro::TokenStream;\n#[proc_macro]\npub fn same(input: TokenStream) -> TokenStream {\n    input\n}\n' > "$1/src/lib.rs"
}
registry() {  # registry: scratch-derive 0.1.0, a procedural macro served for crates.io from $W/registry
  rm -rf -- "${W:?}/registry"; macro_crate "$W/registry/scratch-derive-0.1.0" scratch-derive 0.1.0
  printf '{"files":{},"package":"%s"}\n' "$(printf scratch-derive | sha256sum | cut -c1-64)" > "$W/registry/scratch-derive-0.1.0/.cargo-checksum.json"
  mkdir -p "$W/ws/.cargo"
  printf '[source.crates-io]\nreplace-with = "scratch-registry"\n\n[source.scratch-registry]\ndirectory = "%s/registry"\n' "$W" > "$W/ws/.cargo/config.toml"
}
side() {  # side: the crate tools/side, outside the workspace and listed as outside the artefact
  crate tools/side scratch-side; unjudged tools/side "outside the artefact"
  sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
}

fresh; { lines a 3; printf 'mod m;\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; lines m 4 > "$S/m.rs"; lines t 5 > "$S/t.rs"
run 0 "default features: 4 files read by the compiler in 3 targets: 4 counted" "a crate whose test file the compiler does not read passes"

# The other crate's macro declares a.rs in every build; the test module names the same file, so
# the counter takes it for test code. The compiler's list shows that it is not.
fresh; { lines a 3; printf 'scratch_helper::decl!(a);\n#[cfg(test)]\nmod a;\n'; } > "$S/lib.rs"; lines b 7 > "$S/a.rs"
run 1 "default features: packages/crypto/src/a.rs: compiled outside the tests into packages/crypto, and the counter takes it for test code" "a file that another crate's macro declares and a test module names fails"

# Without the test declaration the counter counts the file (nothing it reads names it): passes.
fresh; { lines a 3; printf 'scratch_helper::decl!(a);\n'; } > "$S/lib.rs"; lines b 7 > "$S/a.rs"
run 0 "default features: 4 files read by the compiler in 3 targets: 4 counted" "a file that only another crate's macro declares is counted and passes"

# A file outside src/ that the counter does not read (the macro's module carries the path).
fresh; { lines a 3; printf 'scratch_helper::decl!(a);\n'; } > "$S/lib.rs"; mkdir "$C/gen"; lines g 4 > "$C/gen/x.rs"
printf '#[path = "../gen/x.rs"]\nmod x;\n' > "$S/a.rs"
run 0 "all features: 5 files read by the compiler in 3 targets: 5 counted" "a file outside src that counted code names passes"

# The release build: what only a build without debug assertions compiles is read.
fresh; { lines a 3; printf 'mod m;\n#[cfg(not(debug_assertions))]\nmod f;\n'; } > "$S/lib.rs"; lines m 4 > "$S/m.rs"; lines f 5 > "$S/f.rs"
run 0 "packages/crypto: 3 read by the compiler, 3 counted or left out by the table, 0 of those read in no configuration" "a counted file that only the release build compiles is read, and the two lists are printed for each crate"
fresh; { lines a 3; printf '#[cfg(not(debug_assertions))]\nscratch_helper::decl!(f);\n#[cfg(test)]\nmod f;\n'; } > "$S/lib.rs"; lines f 5 > "$S/f.rs"
run 1 "release: packages/crypto/src/f.rs: compiled outside the tests into packages/crypto, and the counter takes it for test code" "a file that only the release build compiles and a test module names fails"

# The other direction: a file that the table counts and that no configuration reads fails, unless
# it is in the list of those files with its reason.
fresh; { lines a 3; printf 'mod m;\n#[cfg(target_os = "windows")]\nmod w;\n'; } > "$S/lib.rs"; lines m 4 > "$S/m.rs"; lines w 5 > "$S/w.rs"
run 1 "packages/crypto/src/w.rs: counted, and read by the compiler in no configuration" "a counted file that no configuration reads fails"
entry unread-files packages/crypto/src/w.rs
run 0 "packages/crypto/src/w.rs: counted, read by the compiler in no configuration, and listed as such" "and passes when it is in the list of those files"
fresh; { lines a 3; printf 'mod m;\n'; } > "$S/lib.rs"; lines m 4 > "$S/m.rs"; entry unread-files packages/crypto/src/m.rs
run 1 "packages/crypto/src/m.rs: in the list of files that no configuration reads, and no run finds it as one" "an entry of that list that a configuration reads fails"

# Files with another ending than .rs.
fresh; { lines a 3; printf 'scratch_helper::pull!("../gen/x.inc");\n'; } > "$S/lib.rs"; mkdir "$C/gen"; lines g 4 > "$C/gen/x.inc"
run 1 "packages/crypto/gen/x.inc: compiled outside the tests into packages/crypto, and the counter does not read it and it is not in the list of data files" "an included file without the .rs ending that another crate's macro names fails"
fresh; { lines a 3; printf 'include!("../gen/x.inc");\n'; } > "$S/lib.rs"; mkdir "$C/gen"; lines g 4 > "$C/gen/x.inc"
run 0 "default features: 4 files read by the compiler in 3 targets: 4 counted, 0 left out by the table, 0 data files" "an included file without the .rs ending that the counter counts passes"
fresh; { lines a 3; printf 'pub const T: &str = include_str!("words.txt");\n'; } > "$S/lib.rs"; echo words > "$S/words.txt"
run 1 "packages/crypto/src/words.txt: compiled outside the tests into packages/crypto, and the counter does not read it and it is not in the list of data files" "a data file that is not in the list fails"
data packages/crypto/src/words.txt
run 0 "default features: 4 files read by the compiler in 3 targets: 3 counted, 0 left out by the table, 1 data files" "a data file in the list passes"
fresh; { lines a 3; } > "$S/lib.rs"; data packages/crypto/src/words.txt
run 1 "packages/crypto/src/words.txt: in the list of data files, and no run finds it as one" "an entry of the list that nothing reads fails"
fresh; { lines a 3; printf 'pub const T: &str = include_str!("words.txt");\n'; } > "$S/lib.rs"; echo words > "$S/words.txt"; entry optional-data packages/crypto/src/words.txt
run 0 "default features: 4 files read by the compiler in 3 targets: 3 counted, 0 left out by the table, 1 data files" "an optional data file that is read passes"
fresh; { lines a 3; } > "$S/lib.rs"; entry optional-data packages/crypto/src/words.txt
run 0 "none taken for test code, none unknown to the counter" "an optional data file that nothing reads passes too"
fresh; { lines a 3; printf 'pub const T: &str = include_str!("words.txt");\n'; } > "$S/lib.rs"; echo words > "$S/words.txt"
run 1 "packages/crypto/src/words.txt: compiled outside the tests into packages/crypto" "a file that is read and in no list still fails"
fresh; { lines a 3; printf 'pub const T: &[u8] = include_bytes!("../../kernel/src/shared.rs");\n'; } > "$S/lib.rs"
run 1 "packages/kernel/src/shared.rs: compiled outside the tests into packages/crypto, and the counter counts it for another crate only" "a file of another crate read as data and not in the list fails"

# Files outside the crate's own directory.
fresh; { lines a 3; printf 'scratch_helper::decl_at!("../../../shared/x.rs", x);\n'; } > "$S/lib.rs"; mkdir "$W/ws/shared"; lines x 4 > "$W/ws/shared/x.rs"
run 1 "shared/x.rs: compiled outside the tests into packages/crypto, and the counter does not read it" "a file elsewhere in the repository that another crate's macro names fails"
fresh; { lines a 3; printf '#[path = "../../../shared/x.rs"]\nmod x;\n'; } > "$S/lib.rs"; mkdir "$W/ws/shared"; lines x 4 > "$W/ws/shared/x.rs"
run 0 "default features: 4 files read by the compiler in 3 targets: 4 counted" "a file elsewhere in the repository that the counter counts for the crate passes"
fresh; { lines a 3; printf 'scratch_helper::decl_at!("../../kernel/src/shared.rs", x);\n'; } > "$S/lib.rs"
run 1 "packages/kernel/src/shared.rs: compiled outside the tests into packages/crypto, and the counter counts it for another crate only" "a file counted for another crate only fails"
fresh; { lines a 3; printf 'scratch_helper::decl_at!("../../../../outside/y.rs", y);\n'; } > "$S/lib.rs"; mkdir "$W/outside"; lines y 4 > "$W/outside/y.rs"
run 1 "outside/y.rs: compiled outside the tests into packages/crypto, and the counter does not read it" "a file outside the repository that a crate of the table compiles fails"
fresh; { lines a 3; } > "$S/lib.rs"; printf '#[path = "../../../packages/crypto/src/t.rs"]\nmod t;\n' >> "$H/src/lib.rs"; seal
printf '#[cfg(test)]\nmod t;\n' >> "$S/lib.rs"; lines t 5 > "$S/t.rs"
run 1 "packages/crypto/src/t.rs: compiled outside the tests by a crate outside the table, and the counter takes it for test code" "a file of the crate that a crate outside the table compiles fails"
fresh; { lines a 3; } > "$S/lib.rs"
mkdir "$C/tests"; lines u 3 > "$C/tests/support.rs"; printf '#[path = "../../../packages/crypto/tests/support.rs"]\nmod support;\n' >> "$H/src/lib.rs"; seal
run 1 "packages/crypto/tests/support.rs: compiled outside the tests by a crate outside the table, and the counter does not read it" "a file in the crate's directory that a crate outside the table compiles fails"
outside packages/crypto/tests/support.rs
run 0 "0 data files, 1 listed as code of a crate outside the table" "and passes when it is in the list of those files"
printf 'scratch_helper::decl_at!("../tests/support.rs", support);\n' >> "$S/lib.rs"
run 1 "packages/crypto/tests/support.rs: compiled outside the tests into packages/crypto, and the counter does not read it" "and the list does not excuse it when the crate compiles it too"
fresh; { lines a 3; } > "$S/lib.rs"; lines h 2 > "$H/src/own.rs"; printf 'mod own;\n' >> "$H/src/lib.rs"; seal
run 0 "3 counted, 0 left out by the table, 0 data files, 0 listed as code of a crate outside the table; 2 more files of crates outside the table not judged" "the files of a crate outside the table are not judged"

# Configurations: a file that only a feature compiles is seen by the run with every feature.
fresh; printf '\n[features]\nextra = []\n' >> "$C/Cargo.toml"
{ lines a 3; printf '#[cfg(feature = "extra")]\nscratch_helper::decl!(f);\n#[cfg(test)]\nmod f;\n'; } > "$S/lib.rs"; lines f 5 > "$S/f.rs"
run 1 "all features: packages/crypto/src/f.rs: compiled outside the tests into packages/crypto, and the counter takes it for test code" "a file that a feature compiles and a test module names fails"
fresh; printf '\n[features]\nextra = []\n' >> "$C/Cargo.toml"
{ lines a 3; printf '#[cfg(feature = "extra")]\nmod f;\n'; } > "$S/lib.rs"; lines f 5 > "$S/f.rs"
run 0 "all features: 4 files read by the compiler in 3 targets: 4 counted" "a counted file behind a feature is read with every feature and passes"
fresh; printf '\n[features]\nextra = []\n' >> "$C/Cargo.toml"
{ lines a 3; printf '#[cfg(feature = "extra")]\ncompile_error!("no");\n'; } > "$S/lib.rs"
run 2 "all features: cargo check failed" "a configuration that does not build fails the check"

# A name in a dependency list that is no file stops the check: it would be a file nobody judged.
fresh; { lines a 3; printf 'pub const N: &str = include_str!("/dev/null");\n'; } > "$S/lib.rs"
run 2 "names /dev/null, which is no file" "a name in a dependency list that is no file stops the check"

# The crates. A crate of this repository with no line in the table fails unless it is listed.
fresh; sed -i 's|"packages/kernel"\]|"packages/kernel", "packages/extra"]|' "$W/ws/Cargo.toml"
mkdir -p "$W/ws/packages/extra/src"; printf '[package]\nname = "scratch-extra"\nversion = "0.0.0"\nedition = "2021"\n' > "$W/ws/packages/extra/Cargo.toml"
lines e 9 > "$W/ws/packages/extra/src/lib.rs"; { lines a 3; } > "$S/lib.rs"
run 1 "packages/extra: a crate of this repository with no line in the table, and not in the list of crates outside the table" "a workspace member with no line in the table fails"
unjudged packages/extra "outside the artefact"
run 0 "2 more files of crates outside the table not judged" "and passes when it is in the list of crates outside the table"
fresh; { lines a 3; } > "$S/lib.rs"; mkdir -p "$W/ws/tools/side/src"; lines e 2 > "$W/ws/tools/side/src/lib.rs"
printf '[package]\nname = "scratch-side"\nversion = "0.0.0"\nedition = "2021"\n' > "$W/ws/tools/side/Cargo.toml"
run 1 "tools/side: a crate of this repository with no line in the table" "a crate of the repository that is no member and has no line in the table fails"
fresh; { lines a 3; } > "$S/lib.rs"; unjudged tools/gone "outside the artefact"
run 1 "tools/gone: in the list of crates outside the table, and no run finds it as one" "an entry of that list that is no crate fails"
fresh; { lines a 3; } > "$S/lib.rs"; sed -i 's|, "packages/kernel"\]|]|' "$W/ws/Cargo.toml"
run 1 "packages/kernel: a crate of the table that no configuration builds" "a crate of the table that no configuration builds fails"

# A build script in a crate of the table fails unless it is listed.
fresh; { lines a 3; } > "$S/lib.rs"; printf 'fn main() {}\n' > "$C/build.rs"
run 1 "packages/crypto: a crate of the table with a build script, and not in the list of build scripts" "a build script in a crate of the table fails"
entry build-scripts packages/crypto
run 0 "1 build scripts in crates of the table" "and passes when it is in the list of build scripts"
rm -- "$C/build.rs"
run 1 "packages/crypto: in the list of build scripts, and no run finds it as one" "an entry of that list without a build script fails"

# The kinds of the crates outside the table. A crate listed as outside the artefact that a crate of
# the table depends on (normal or build, directly or through other crates) fails: code moved into a
# listed crate is not unseen.
fresh; { lines a 3; printf 'pub use scratch_side::*;\n'; } > "$S/lib.rs"; crate tools/side scratch-side
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
printf 'scratch-side = { path = "../../tools/side" }\n' >> "$C/Cargo.toml"; unjudged tools/side "outside the artefact"
run 1 "tools/side: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/crypto (packages/crypto -> tools/side)" "a listed crate outside the artefact that a crate of the table depends on fails"
fresh; { lines a 3; } > "$S/lib.rs"; crate tools/side scratch-side
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
printf '\n[dev-dependencies]\nscratch-side = { path = "../../tools/side" }\n' >> "$C/Cargo.toml"; unjudged tools/side "outside the artefact"
run 0 "listed outside the table: 1 outside the artefact, 1 vendored" "a listed crate outside the artefact that a crate of the table names as a dev-dependency only passes"
printf '\n[dependencies]\nscratch-side = { path = "../../tools/side" }\n' >> "$K/Cargo.toml"
run 1 "tools/side: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/kernel (packages/kernel -> tools/side)" "and fails when another crate of the table depends on it"
fresh; { lines a 3; } > "$S/lib.rs"; crate tools/side scratch-side
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
printf 'fn main() {}\n' > "$K/build.rs"; entry build-scripts packages/kernel
printf '\n[build-dependencies]\nscratch-side = { path = "../../tools/side" }\n' >> "$K/Cargo.toml"; unjudged tools/side "outside the artefact"
run 1 "tools/side: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/kernel (packages/kernel -> tools/side)" "a listed crate outside the artefact that is a build dependency of a crate of the table fails"
fresh; { lines a 3; } > "$S/lib.rs"; crate tools/side scratch-side
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
printf '\n[dependencies]\nscratch-side = { path = "../../tools/side", optional = true }\n\n[features]\nextra = ["dep:scratch-side"]\n' >> "$K/Cargo.toml"; unjudged tools/side "outside the artefact"
run 1 "tools/side: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/kernel (packages/kernel -> tools/side)" "a listed crate outside the artefact that an optional dependency behind a feature brings in fails"
fresh; { lines a 3; } > "$S/lib.rs"; crate tools/side scratch-side
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/side"]|' "$W/ws/Cargo.toml"
printf 'scratch-side = { path = "../../tools/side" }\n' | tee -a "$H/Cargo.toml.orig" >> "$H/Cargo.toml"
sed -i 's|^edition = "2021"$|&\n\n[dependencies]|' "$H/Cargo.toml" "$H/Cargo.toml.orig"; seal; unjudged tools/side "outside the artefact"
run 1 "tools/side: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/crypto (packages/crypto -> vendor/scratch-helper-0.0.0 -> tools/side)" "a listed crate outside the artefact that a crate of the table reaches through another crate fails"
# A crate of the table split in two, the second half listed: as outside the artefact it fails when
# a crate of the table depends on it; as vendored it fails unless it is the crate its record names.
fresh; { lines a 3; printf 'pub use scratch_split::*;\n'; } > "$S/lib.rs"; crate packages/split scratch-split
sed -i 's|"packages/kernel"\]|"packages/kernel", "packages/split"]|' "$W/ws/Cargo.toml"
printf 'scratch-split = { path = "../split" }\n' >> "$C/Cargo.toml"; unjudged packages/split "outside the artefact"
run 1 "packages/split: listed as outside the artefact, and a normal or build dependency of the crate of the table packages/crypto" "the second half of a split crate of the table, listed as outside the artefact, fails"
sed -i 's|"packages/split": ("outside the artefact"|"packages/split": ("vendored"|' "$W/ws/tools/check-lines-compiled.sh"
run 1 "packages/split: listed as vendored, and it does not lie directly in vendor/" "and listed as vendored outside vendor/ it fails"
fresh; { lines a 3; printf 'pub use scratch_split::*;\n'; } > "$S/lib.rs"; crate vendor/scratch-split-0.0.0 scratch-split
printf 'scratch-split = { path = "../../vendor/scratch-split-0.0.0" }\n' >> "$C/Cargo.toml"; unjudged vendor/scratch-split-0.0.0 vendored
run 1 "vendor/scratch-split-0.0.0: listed as vendored, and no line of vendor/CRATES.txt names it" "in vendor/ without a record it fails"
seal
run 1 "vendor/scratch-split-0.0.0: listed as vendored, and it holds no Cargo.toml.orig, which every published crate holds" "with a record and without Cargo.toml.orig it fails"
fresh; { lines a 3; } > "$S/lib.rs"; lines b 2 >> "$H/src/lib.rs"
run 1 "vendor/scratch-helper-0.0.0: listed as vendored, and vendor/scratch-helper-0.0.0/src/lib.rs differs from vendor/MANIFEST.sha256" "a vendored crate with a changed file fails"
fresh; { lines a 3; } > "$S/lib.rs"; lines b 2 > "$H/src/more.rs"
run 1 "vendor/scratch-helper-0.0.0: listed as vendored, and vendor/scratch-helper-0.0.0/src/more.rs is not in vendor/MANIFEST.sha256" "a vendored crate with an added file fails"
fresh; { lines a 3; } > "$S/lib.rs"; crate tools/side scratch-side; entry unjudged-crates tools/side
run 1 "tools/side: in the list of crates outside the table without the kind" "an entry of that list without its kind fails"
# A symbolic link in a vendored crate fails, even when the record names it with the hash of what it
# points to.
fresh; { lines a 3; } > "$S/lib.rs"; ln -s lib.rs "$H/src/link.rs"; seal
( cd "$W/ws/vendor" && sha256sum scratch-helper-0.0.0/src/link.rs >> MANIFEST.sha256 )
run 1 "vendor/scratch-helper-0.0.0: listed as vendored, and vendor/scratch-helper-0.0.0/src/link.rs is a symbolic link" "a vendored crate with a symbolic link fails, also when the record names it"

# The sources. A package in the normal and build dependencies of the crates of the table comes
# from the crates.io registry or from a path inside the repository: the check reads no file of any
# other source. Another source fails, naming the package and the chain, unless it is listed.
fresh; { lines a 3; printf 'pub use scratch_far::*;\n'; } > "$S/lib.rs"; far
printf 'scratch-far = { git = "file://%s/outside/far" }\n' "$W" >> "$C/Cargo.toml"
# The one cargo command here that is allowed past an inherited CARGO_NET_OFFLINE: cargo's offline mode refuses to
# clone any git source, a local file:// repository included, and this fetch is that clone, into the cargo home of
# the scratch directory (no network is used). Every check below runs with --offline.
( cd "$W/ws" && env -u CARGO_NET_OFFLINE CARGO_HOME="$W/cargo-home" cargo fetch -q ) || { echo "NOT OK the git fixture is not fetched"; fail=1; }
CARGO_HOME="$W/cargo-home" run 1 "neither from the crates.io registry nor from a path inside this repository, and a normal or build dependency of the crate of the table packages/crypto (packages/crypto -> scratch-far 0.0.0), and not in the list of other sources" "a git dependency of a crate of the table fails"
has "check-lines-compiled: scratch-far 0.0.0 git+file://" "and the failure names the package and its source"
key=$(sed -n 's/^check-lines-compiled: \(scratch-far 0\.0\.0 git+[^ ]*\): neither from.*/\1/p' <<<"$last" | head -n 1)
entry other-sources "$key"
CARGO_HOME="$W/cargo-home" run 0 "the sources of those packages: 0 the crates.io registry, 3 paths inside this repository, 1 listed as other sources" "and passes when it is in the list of other sources"
fresh; { lines a 3; printf 'pub use scratch_far::*;\n'; } > "$S/lib.rs"; far
printf 'scratch-far = { path = "../../../outside/far" }\n' >> "$C/Cargo.toml"
run 1 "neither from the crates.io registry nor from a path inside this repository, and a normal or build dependency of the crate of the table packages/crypto (packages/crypto -> scratch-far 0.0.0), and not in the list of other sources" "a path dependency outside the repository fails"
has "check-lines-compiled: scratch-far 0.0.0 path /" "and the failure names the package and its directory"
fresh; { lines a 3; } > "$S/lib.rs"
run 0 "the sources of those packages: 0 the crates.io registry, 3 paths inside this repository, 0 listed as other sources" "with no other source the check counts the sources and passes"
entry other-sources "scratch-gone 0.0.0 git+file:///nowhere"
run 1 "scratch-gone 0.0.0 git+file:///nowhere: in the list of other sources, and no run finds it as one" "an entry of that list that no package matches fails"
# Procedural macros. A procedural-macro crate of the repository fails unless it is listed: one that
# cargo metadata holds (a workspace member), and one that only its Cargo.toml shows (outside the
# workspace).
fresh; { lines a 3; } > "$S/lib.rs"; macro_crate "$W/ws/tools/pm" scratch-pm 0.0.0; unjudged tools/pm "outside the artefact"
sed -i 's|"packages/kernel"\]|"packages/kernel", "tools/pm"]|' "$W/ws/Cargo.toml"
run 1 "tools/pm: a procedural-macro crate of this repository, and not in the list of procedural-macro crates" "a procedural-macro crate of the repository fails"
entry proc-macro-crates tools/pm
run 0 "procedural-macro crates of this repository: 1;" "and passes when it is in the list of procedural-macro crates"
fresh; { lines a 3; } > "$S/lib.rs"; macro_crate "$W/ws/tools/pm" scratch-pm 0.0.0; unjudged tools/pm "outside the artefact"
sed -i 's|exclude = \["vendor"\]|exclude = ["vendor", "tools/pm"]|' "$W/ws/Cargo.toml"
run 1 "tools/pm: a procedural-macro crate of this repository, and not in the list of procedural-macro crates" "a procedural-macro crate outside the workspace fails too, read from its Cargo.toml"
# A procedural macro from the registry, anywhere in the graph, must be pinned by name and version.
fresh; { lines a 3; } > "$S/lib.rs"; registry; printf 'scratch-derive = "0.1.0"\n' >> "$C/Cargo.toml"
run 1 "scratch-derive 0.1.0: a procedural macro from the crates.io registry in the dependency graph of this repository (packages/crypto -> scratch-derive 0.1.0), and not in the pinned list of procedural macros" "a procedural macro from the registry that is not pinned fails"
entry proc-macros "scratch-derive 0.1.0"
run 0 "procedural macros from outside it: 1, 1 pinned" "and passes when it is pinned by name and version"
has "the sources of those packages: 1 the crates.io registry, 3 paths inside this repository" "and the fixture's macro counts as one from the crates.io registry"
fresh; { lines a 3; } > "$S/lib.rs"; registry; printf 'scratch-derive = "0.1.0"\n' >> "$C/Cargo.toml"; entry proc-macros "scratch-derive 0.1.1"
run 1 "scratch-derive 0.1.0: a procedural macro from the crates.io registry" "a procedural macro pinned at another version fails"
has "scratch-derive 0.1.1: in the list of pinned procedural macros, and no run finds it as one" "and the pin of the other version is named as unused"
fresh; { lines a 3; } > "$S/lib.rs"; registry; printf '\n[dev-dependencies]\nscratch-derive = "0.1.0"\n' >> "$K/Cargo.toml"
run 1 "scratch-derive 0.1.0: a procedural macro from the crates.io registry in the dependency graph of this repository (packages/kernel -> scratch-derive 0.1.0)" "a procedural macro that only a dev-dependency brings in fails too"
# A procedural macro from another source needs both lists: other sources and the pinned macros.
fresh; { lines a 3; } > "$S/lib.rs"; macro_crate "$W/outside/far" scratch-far 0.0.0
printf 'scratch-far = { path = "../../../outside/far" }\n' >> "$C/Cargo.toml"
run 1 "a procedural macro from outside the crates.io registry in the dependency graph of this repository (packages/crypto -> scratch-far 0.0.0)" "a procedural macro by a path outside the repository fails"
key=$(sed -n 's/^check-lines-compiled: \(scratch-far 0\.0\.0 path [^:]*\): neither from.*/\1/p' <<<"$last" | head -n 1)
entry other-sources "$key"
run 1 "$key: a procedural macro from outside the crates.io registry" "and still fails when it is in the list of other sources only"
entry proc-macros "$key"
run 0 "procedural macros from outside it: 1, 1 pinned" "and passes when it is in the pinned list too"

# A path dependency outside the repository fails for every crate of the repository, not only in
# the normal and build dependencies of the table: in the graph of cargo metadata, and in the
# Cargo.toml of a crate outside the workspace (its dependencies and its patches).
fresh; { lines a 3; } > "$S/lib.rs"; far
printf '\n[dev-dependencies]\nscratch-far = { path = "../../../outside/far" }\n' >> "$K/Cargo.toml"
run 1 "neither from the crates.io registry nor from a path inside this repository, and a dependency of the crate of this repository packages/kernel (packages/kernel -> scratch-far 0.0.0), and not in the list of other sources" "a path dev-dependency outside the repository fails"
fresh; { lines a 3; } > "$S/lib.rs"; far; side
printf '\n[dependencies]\nscratch-far = { path = "../../../outside/far" }\n' >> "$W/ws/tools/side/Cargo.toml"
run 1 "a path dependency outside this repository ([dependencies] scratch-far in tools/side/Cargo.toml), and not in the list of other sources" "a path dependency outside the repository of a crate outside the workspace fails, read from its Cargo.toml"
has "check-lines-compiled: scratch-far 0.0.0 path /" "and the failure names the package and its directory"
key=$(sed -n 's/^check-lines-compiled: \(scratch-far 0\.0\.0 path [^:]*\): a path dependency.*/\1/p' <<<"$last" | head -n 1)
entry other-sources "$key"
run 0 "path dependencies outside this repository in its manifests beyond that graph: 1, 1 listed" "and passes when it is in the list of other sources"
fresh; { lines a 3; } > "$S/lib.rs"; far; side
printf '\n[patch.crates-io]\nscratch-far = { path = "../../../outside/far" }\n' >> "$W/ws/tools/side/Cargo.toml"
run 1 "a path dependency outside this repository ([patch.crates-io] scratch-far in tools/side/Cargo.toml)" "a patch by a path outside the repository fails too"

# A build script fails in any crate of the repository unless it is listed, not only in a crate of
# the table: a workspace member, a crate outside the workspace (its Cargo.toml), a vendored crate.
fresh; { lines a 3; } > "$S/lib.rs"; sed -i 's|"packages/kernel"\]|"packages/kernel", "packages/extra"]|' "$W/ws/Cargo.toml"
crate packages/extra scratch-extra; unjudged packages/extra "outside the artefact"; printf 'fn main() {}\n' > "$W/ws/packages/extra/build.rs"
run 1 "packages/extra: a crate of this repository with a build script, and not in the list of build scripts" "a build script in a workspace crate outside the table fails"
entry build-scripts packages/extra
run 0 "build scripts in crates of this repository: 1;" "and passes when it is in the list of build scripts"
fresh; { lines a 3; } > "$S/lib.rs"; side; printf 'fn main() {}\n' > "$W/ws/tools/side/build.rs"
run 1 "tools/side: a crate of this repository with a build script, and not in the list of build scripts" "a build script in a crate outside the workspace fails, read from its Cargo.toml"
sed -i 's|^edition = "2021"$|&\nbuild = false|' "$W/ws/tools/side/Cargo.toml"
run 0 "build scripts in crates of this repository: 0;" "and a build.rs that build = false turns off is none, as cargo takes it"
fresh; { lines a 3; } > "$S/lib.rs"; printf 'fn main() {}\n' > "$H/build.rs"; seal
run 1 "vendor/scratch-helper-0.0.0: a crate of this repository with a build script, and not in the list of build scripts" "a build script in a vendored crate fails"
exit $fail
