#!/usr/bin/env bash
# check-lines-test.sh: which files tools/check-lines.sh counts, on a scratch crate (no build).
#
#   tools/check-lines-test.sh
#
# The scratch workspace holds a copy of the script and one crate, packages/crypto (src/ is the first
# line of the script's table). Every file is made of one-line constants, so its code lines are
# known; a declaration line (`mod name;`, an attribute, an `include!`) is a code line of the file
# that holds it, except an attribute between `#[cfg(test)]` and its `mod`, which the script drops
# with the test module. Each case names the sum it expects in a comment.
# The cases:
# - test code is not counted: a `#[cfg(test)] mod name;`, a file below it, a file declared inside
#   an inline test module, with an attribute between, `cfg(all(test, ..))`, a file below a test
#   file that the test file names plainly, a file outside src/ that only test code names;
# - ordinary code is counted: a file of a plain module, a file below one, a file that code outside
#   the tests names with `#[path]` or `include!` although a test module names it too, wherever it
#   lies (under a directory called tests, outside src/, without the .rs ending), and the files
#   beside a `#[path]` file that it declares;
# - a `#[path]` never makes a file test code: a file under src/ that only test code names with
#   `#[path]` is counted (on the declaration, on an inline module around it, in a test file), and
#   so is a file that a plain declaration in test code names too;
# - a crate root is never test code (src/lib.rs, src/main.rs, src/bin/*.rs, a `[[bin]]` path of
#   Cargo.toml), whatever names it; the sub-modules of a root lie beside it, those of a file below
#   the root called lib.rs or main.rs in lib/ or main/;
# - what is counted in doubt: `cfg(any(test, ..))`, `cfg(not(test))`, a `cfg(test)` inside
#   `cfg_attr`, a `cfg_attr` path, an inner `#![cfg(test)]`, a `#[cfg(test)]` in a comment, an
#   `include!` in test code;
# - `include_str!` and `include_bytes!` change nothing; an `include!` that is not one string fails;
# - macros: a module inside a macro call is counted even under `cfg(test)`; a `macro_rules!` that
#   can write a `mod`, an `include!` or a `#[path]` fails the check, and so does an import of
#   `include` under another name, each with its file and line; in a test file neither fails.
# The inline test module itself is not counted either, up to the brace that closes it: a brace in
# a string, a comment or a character literal does not end it late, the code after the closing
# brace on its line is counted, and a module whose braces do not pair is counted whole.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
command -v tokei >/dev/null || { echo "check-lines-test: tokei is not installed, nothing checked"; exit 0; }
W=$(mktemp -d)
trap 'rm -rf -- "${W:?}"' EXIT
fail=0
C=$W/ws/packages/crypto
S=$C/src
lines() {  # lines PREFIX N: N code lines
  local i; for ((i = 1; i <= $2; i++)); do echo "pub const $1$i: u8 = 0;"; done
}
fresh() {  # an empty workspace with the script
  rm -rf -- "${W:?}/ws"; mkdir -p "$W/ws/tools" "$S"
  cp "$HERE/check-lines.sh" "$W/ws/tools/check-lines.sh"
}
count() {  # the code lines the script reports for heartwood-crypto
  bash "$W/ws/tools/check-lines.sh" 2>&1 | awk '$1 == "check-lines:" && $2 == "heartwood-crypto" { print $3; exit }'
}
expect() {  # expect WANT NAME
  local got; got=$(count)
  if [ "$got" = "$1" ]; then echo "ok $2"; else echo "NOT OK $2 (counted ${got:-nothing}, want $1)"; fail=1; fi
}
said() {  # said TEXT NAME: the script says TEXT
  if bash "$W/ws/tools/check-lines.sh" 2>&1 | grep -qF -- "$1"; then echo "ok $2"; else echo "NOT OK $2"; fail=1; fi
}
refused() {  # refused NAME [FILE:LINE]: the script fails with exit 3 and names the reason (and the place)
  local out rc; out=$(bash "$W/ws/tools/check-lines.sh" 2>&1); rc=$?
  if [ "$rc" -eq 3 ] && grep 'cannot be read from the text' <<<"$out" | grep -qF -- "packages/crypto/${2:-}"; then echo "ok $1"
  else echo "NOT OK $1 (exit $rc)"; fail=1; fi
}

fresh; lines a 3 > "$S/lib.rs"
expect 3 "a lone file is counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 5 "a #[cfg(test)] mod name; file is not counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; { lines t 5; echo 'mod sub;'; } > "$S/t.rs"
mkdir "$S/t"; lines s 7 > "$S/t/sub.rs"
expect 5 "a file below a test module file is not counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; { lines t 5; echo 'mod sub;'; } > "$S/t.rs"
mkdir -p "$S/t/sub"; { lines s 7; echo 'mod deep;'; } > "$S/t/sub/mod.rs"; lines d 11 > "$S/t/sub/deep.rs"
expect 5 "a file two levels below a test module is not counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    mod sub;\n}\n'; } > "$S/lib.rs"
mkdir "$S/tests"; lines s 7 > "$S/tests/sub.rs"
expect 3 "a file declared inside an inline test module is not counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod a {\n    mod b {\n        mod c;\n    }\n}\n'; } > "$S/lib.rs"
mkdir -p "$S/a/b"; lines c 7 > "$S/a/b/c.rs"
expect 3 "a file declared two inline modules below a #[cfg(test)] is not counted"

fresh; { lines a 3; printf '#[cfg(test)]\n#[allow(dead_code)]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 5 "a test module file with another attribute after #[cfg(test)] is not counted"

fresh; { lines a 3; printf '#[cfg( test )]\npub(crate) mod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 5 "a #[cfg( test )] pub(crate) mod name; file is not counted"

fresh; { lines a 3; printf 'mod ord;\n'; } > "$S/lib.rs"; { lines o 4; echo 'mod sub;'; } > "$S/ord.rs"
mkdir "$S/ord"; lines s 7 > "$S/ord/sub.rs"
expect 16 "a file of a plain module and the file below it are counted"

fresh; { lines a 3; printf 'mod plain {\n    mod sub;\n}\n'; } > "$S/lib.rs"
mkdir "$S/plain"; lines s 7 > "$S/plain/sub.rs"
expect 13 "a file declared inside an inline plain module is counted"

# One file that a test module and a plain module both declare by its place: counted.
fresh; { lines a 3; printf 'mod m;\n#[cfg(test)]\nmod m {\n    mod shared;\n}\n'; } > "$S/lib.rs"
{ lines m 4; echo 'mod shared;'; } > "$S/m.rs"; mkdir "$S/m"; lines s 7 > "$S/m/shared.rs"
expect 16 "a file declared from a test module and from a plain module is counted"

# The inline test module's own lines are still left out of a counted file.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n'; lines t 9; printf '}\n'; } > "$S/lib.rs"
expect 3 "an inline test module is not counted"

# A brace that opens in a string, a comment or a character literal of the test module does not
# keep the pass going: lib 3 + the 2 constants after the module + mod = 6; after.rs 5.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    const S: &str = "{";\n}\npub const AFTER1: u8 = 0;\npub const AFTER2: u8 = 0;\nmod after;\n'; } > "$S/lib.rs"; lines b 5 > "$S/after.rs"
expect 11 "the code after an inline test module with an opening brace in a string is counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    // an open {\n    const C: char = \047{\047;\n    const R: &str = r#"{ " {"#;\n    /* { */\n}\npub const AFTER1: u8 = 0;\npub const AFTER2: u8 = 0;\n'; } > "$S/lib.rs"
expect 5 "the code after an inline test module with opening braces in comments and literals is counted"

# The code after the closing brace, on its line: lib 3 + SAME_LINE + NEXT.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tests { fn t() {} } pub const SAME_LINE: u8 = 0;\npub const NEXT: u8 = 0;\n'; } > "$S/lib.rs"
expect 5 "the code after an inline test module on its closing line is counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    fn t() {}\n} pub const SAME_LINE: u8 = 0;\npub const NEXT: u8 = 0;\n'; } > "$S/lib.rs"
expect 5 "the code after the closing brace of a longer inline test module is counted"

# A closing brace in a string ends the plain count of braces early: the rest of the module stays
# counted, as it was (T, the module's brace) with AFTER: lib 3 + 3.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    const S: &str = "}";\n    const T: u8 = 0;\n}\npub const AFTER: u8 = 0;\n'; } > "$S/lib.rs"
expect 6 "an inline test module with a closing brace in a string is not taken out further than before"

# Braces that do not pair: the module is counted whole (cfg, mod, fn), and the script says so.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    fn t() {\n'; } > "$S/lib.rs"
expect 6 "an inline test module whose braces do not pair is counted whole"
said "packages/crypto/src/lib.rs:5: the braces of this inline test module do not pair" "the script says that it counts such a module"

# ---- #[path]

# lib 3 + cfg, mod, path, mod = 7; t.rs 5 is code of `real` as well as a test module.
fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n#[path = "t.rs"]\nmod real;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 12 "a file a test module declares and code names with #[path] is counted"

# lib 3 + path, mod = 5 (the inline test module goes with its cfg line); helper 7.
fresh; { lines a 3; printf '#[path = "tests/helper.rs"]\nmod h;\n#[cfg(test)]\nmod tests {\n    mod helper;\n}\n'; } > "$S/lib.rs"
mkdir "$S/tests"; lines s 7 > "$S/tests/helper.rs"
expect 12 "a file under a directory called tests that code names with #[path] is counted"

# A #[path] in test code never takes a file out of the count: the script cannot tell that no
# declaration it does not see (a crate root has none) brings the file into the other builds.
# lib 3 + cfg, mod = 5 (the path line between is dropped); d.rs 4 and fixtures/data.rs 7.
fresh; { lines a 3; printf '#[cfg(test)]\n#[path = "fixtures/data.rs"]\nmod d;\n'; } > "$S/lib.rs"
mkdir "$S/fixtures"; lines f 7 > "$S/fixtures/data.rs"; lines d 4 > "$S/d.rs"
expect 16 "a file under src that only a test module names with #[path] is counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod tests {\n    #[path = "x.rs"]\n    mod x;\n}\n'; } > "$S/lib.rs"
mkdir "$S/tests"; lines x 7 > "$S/tests/x.rs"
expect 10 "a file named with #[path] inside an inline test module is counted"

# lib 5; t.rs is test code (not counted); deep/x.rs 7, which it names with #[path], is counted.
fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; { lines t 5; printf '#[path = "deep/x.rs"]\nmod x;\n'; } > "$S/t.rs"
mkdir "$S/deep"; lines x 7 > "$S/deep/x.rs"
expect 12 "a file that only a test file names with #[path] is counted"

# A plain declaration inside an inline test module that a #[path] sends elsewhere picks its file
# as a #[path] does. lib 3 (the module goes); a.rs 5.
fresh; { lines a 3; printf '#[cfg(test)]\n#[path = "."]\nmod t {\n    mod a;\n}\n'; } > "$S/lib.rs"; lines b 5 > "$S/a.rs"
expect 8 "a file named through an inline test module with #[path] is counted"

# A file with a plain declaration in test code and a #[path] in test code: counted. lib 3 + 4; t 5.
fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n#[cfg(test)]\n#[path = "t.rs"]\nmod again;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 12 "a file test code names plainly and with #[path] is counted"

# ---- crate roots

# The root named by a test-only #[path]: lib 3 + mod, cfg, mod = 6 (the path line is dropped); a.rs 7.
fresh; { lines a 3; printf 'mod a;\n#[cfg(test)]\n#[path = "lib.rs"]\nmod whole;\n'; } > "$S/lib.rs"; lines b 7 > "$S/a.rs"
expect 13 "a crate root that a test module names with #[path] is counted with its modules"

# The same from a binary's root: lib 4, a 7, bin/tool.rs 6 + cfg, mod = 8.
fresh; { lines a 3; printf 'mod a;\n'; } > "$S/lib.rs"; lines b 7 > "$S/a.rs"; mkdir "$S/bin"
{ lines m 6; printf '#[cfg(test)]\n#[path = "../lib.rs"]\nmod lib_again;\n'; } > "$S/bin/tool.rs"
expect 19 "the library root that a binary's test module names with #[path] is counted"

# A root that a test module declares by its place: lib 3 + 5 = 8 (main.rs is a root), main 4; and
# src/bin/tool.rs 6, declared from an inline test module called bin.
fresh; { lines a 3; printf '#[cfg(test)]\nmod main;\n#[cfg(test)]\nmod bin {\n    mod tool;\n}\n'; } > "$S/lib.rs"; lines m 4 > "$S/main.rs"
mkdir "$S/bin"; lines t 6 > "$S/bin/tool.rs"
expect 15 "a crate root that a test module declares by its place is counted"

# The sub-modules of a binary's root lie beside it: bin/tool.rs 6 + mod = 7 names bin/helper.rs 8,
# which the library's inline test module `bin` names too. lib 3.
fresh; { lines a 3; printf '#[cfg(test)]\nmod bin {\n    mod helper;\n}\n'; } > "$S/lib.rs"; mkdir "$S/bin"
{ lines m 6; printf 'mod helper;\n'; } > "$S/bin/tool.rs"; lines h 8 > "$S/bin/helper.rs"
expect 18 "the sub-module beside a binary's root is counted"

# A root that Cargo.toml names: tool/entry.rs 6 + mod = 7 is a root, its sub-module tool/part.rs 8
# lies beside it; the library's test module `tool` declares both by their place. lib 3 + 6 = 9.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tool {\n    mod entry;\n    mod part;\n}\n'; } > "$S/lib.rs"; mkdir "$S/tool"
{ lines e 6; printf 'mod part;\n'; } > "$S/tool/entry.rs"; lines p 8 > "$S/tool/part.rs"
printf '[package]\nname = "x"\n\n[[bin]]\nname = "tool"\npath = "src/tool/entry.rs"\n' > "$C/Cargo.toml"
expect 18 "a root that Cargo.toml names and the sub-module beside it are counted"

# The same files without the Cargo.toml entry are what the test module makes of them.
fresh; { lines a 3; printf '#[cfg(test)]\nmod tool {\n    mod entry;\n    mod part;\n}\n'; } > "$S/lib.rs"; mkdir "$S/tool"
{ lines e 6; printf 'mod part;\n'; } > "$S/tool/entry.rs"; lines p 8 > "$S/tool/part.rs"
expect 3 "the same files without the Cargo.toml entry are test code"

# A root outside src/ that Cargo.toml names is code of the crate: lib 3, ../alt/main.rs 6.
fresh; lines a 3 > "$S/lib.rs"; mkdir "$C/alt"; lines m 6 > "$C/alt/main.rs"
printf '[package]\nname = "x"\n\n[[bin]]\nname = "alt"\npath = "alt/main.rs"\n' > "$C/Cargo.toml"
expect 9 "a root outside src that Cargo.toml names is counted"

# Below the root, a file called lib.rs is an ordinary module file: its sub-module is foo/lib/x.rs
# (5), which an inline test module names by its place too. lib 3 + mod = 4 (the test module goes);
# foo/mod.rs 1; foo/lib.rs 1.
fresh; { lines a 3; printf 'mod foo;\n#[cfg(test)]\nmod foo {\n    mod lib {\n        mod x;\n    }\n}\n'; } > "$S/lib.rs"
mkdir -p "$S/foo/lib"; echo 'mod lib;' > "$S/foo/mod.rs"; echo 'mod x;' > "$S/foo/lib.rs"; lines x 5 > "$S/foo/lib/x.rs"
expect 11 "the sub-module of a file called lib.rs below the root is counted"

fresh; { lines a 3; printf 'mod foo;\n#[cfg(test)]\nmod foo {\n    mod main {\n        mod x;\n    }\n}\n'; } > "$S/lib.rs"
mkdir -p "$S/foo/main"; echo 'mod main;' > "$S/foo/mod.rs"; echo 'mod x;' > "$S/foo/main.rs"; lines x 5 > "$S/foo/main/x.rs"
expect 11 "the sub-module of a file called main.rs below the root is counted"

# lib 3 + path, mod = 5; common.rs 7 lies outside src/, in the crate's tests/.
fresh; { lines a 3; printf '#[path = "../tests/common.rs"]\nmod c;\n'; } > "$S/lib.rs"
mkdir "$C/tests"; lines c 7 > "$C/tests/common.rs"
expect 12 "a file outside src that code names with #[path] is counted"

fresh; { lines a 3; printf '#[cfg(test)]\n#[path = "../tests/common.rs"]\nmod c;\n'; } > "$S/lib.rs"
mkdir "$C/tests"; lines c 7 > "$C/tests/common.rs"
expect 5 "a file outside src that only a test module names with #[path] is not counted"

# lib 5; ext/imp.rs 4 + mod = 5; its sub-module lies beside it (ext/sub.rs 7), not under ext/imp/.
fresh; { lines a 3; printf '#[path = "../ext/imp.rs"]\nmod a;\n'; } > "$S/lib.rs"
mkdir "$C/ext"; { lines i 4; echo 'mod sub;'; } > "$C/ext/imp.rs"; lines s 7 > "$C/ext/sub.rs"
expect 17 "the sub-module beside a #[path] file outside src is counted"

# foo.rs is not a mod.rs: the path inside its inline module starts at src/foo/inner/. The test
# file names the same file, so a wrong reading of foo.rs would leave it out. lib 6, foo 4+4, t out, p 7.
fresh; { lines a 3; printf 'mod foo;\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"
{ lines f 4; printf 'mod inner {\n    #[path = "p.rs"]\n    mod p;\n}\n'; } > "$S/foo.rs"
{ lines t 5; printf '#[path = "foo/inner/p.rs"]\nmod p;\n'; } > "$S/t.rs"
mkdir -p "$S/foo/inner"; lines p 7 > "$S/foo/inner/p.rs"
expect 21 "a #[path] inside an inline module of a plain file is read from the module's directory"

# An inline module with #[path = "dir"] holds its files in dir. lib 3 + path, mod {, mod x, } + cfg, mod = 9; x 7.
fresh; { lines a 3; printf '#[path = "dir"]\nmod inl {\n    mod x;\n}\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"
{ lines t 5; printf '#[path = "dir/x.rs"]\nmod x;\n'; } > "$S/t.rs"; mkdir "$S/dir"; lines x 7 > "$S/dir/x.rs"
expect 16 "a file inside an inline module with #[path] is read from that directory"

# ---- cfg forms

fresh; { lines a 3; printf '#[cfg(all(test, feature = "x"))]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 5 "a #[cfg(all(test, ..))] module file is not counted"

fresh; { lines a 3; printf '#[cfg(any(test, all(test, unix)))]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 5 "a #[cfg(any(..))] of test-only members is not counted"

fresh; { lines a 3; printf '#[cfg(any(test, feature = "x"))]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 10 "a #[cfg(any(test, ..))] module file is counted"

fresh; { lines a 3; printf '#[cfg(all(not(test), unix))]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 10 "a #[cfg(all(not(test), ..))] module file is counted"

# The same file for the test build and for the other builds: lib 3 + 4 = 7, m 5.
fresh; { lines a 3; printf '#[cfg(test)]\nmod m;\n#[cfg(not(test))]\nmod m;\n'; } > "$S/lib.rs"; lines m 5 > "$S/m.rs"
expect 12 "a file declared under cfg(test) and under cfg(not(test)) is counted"

fresh; { lines a 3; printf '#[cfg_attr(feature = "x", cfg(test))]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 10 "a cfg(test) inside cfg_attr leaves the file counted"

# lib 3 + cfg_attr, mod + cfg, mod = 7; m.rs 4 and alt.rs 5 (which a test module names too).
fresh; { lines a 3; printf '#[cfg_attr(test, path = "alt.rs")]\nmod m;\n#[cfg(test)]\nmod alt;\n'; } > "$S/lib.rs"
lines m 4 > "$S/m.rs"; lines l 5 > "$S/alt.rs"
expect 16 "both files of a module with a cfg_attr path are counted"

# Two paths on one declaration, the first under a cfg_attr: the build without tests takes prod.rs
# (5), which a test module names by its place too. lib 3 + cfg_attr, path, mod + cfg, mod = 8; t.rs 4.
fresh; { lines a 3; printf '#[cfg_attr(not(test), path = "prod.rs")]\n#[path = "t.rs"]\nmod m;\n#[cfg(test)]\nmod prod;\n'; } > "$S/lib.rs"
lines t 4 > "$S/t.rs"; lines p 5 > "$S/prod.rs"
expect 17 "the cfg_attr path of a module that also has a plain path is counted"

# The same with the cfg_attr path outside src/: lib 3 + 3 = 6; t.rs 4; ../ext/prod.rs 5.
fresh; { lines a 3; printf '#[cfg_attr(not(test), path = "../ext/prod.rs")]\n#[path = "t.rs"]\nmod m;\n'; } > "$S/lib.rs"
lines t 4 > "$S/t.rs"; mkdir "$C/ext"; lines p 5 > "$C/ext/prod.rs"
expect 15 "the cfg_attr path outside src of a module that also has a plain path is counted"

# On an inline module: lib 3 + cfg_attr, path, mod {, mod x, } = 8; ../ext/x.rs 5 and inl/x.rs 3.
fresh; { lines a 3; printf '#[cfg_attr(not(test), path = "../ext")]\n#[path = "inl"]\nmod inl {\n    mod x;\n}\n'; } > "$S/lib.rs"
mkdir "$C/ext" "$S/inl"; lines x 5 > "$C/ext/x.rs"; lines i 3 > "$S/inl/x.rs"
expect 16 "both directories of an inline module with a cfg_attr path and a plain path are counted"

# Two plain paths: both files are followed. lib 3 + path, path, mod + 4 = 10; a.rs 4, b.rs 5.
fresh; { lines a 3; printf '#[path = "a.rs"]\n#[path = "b.rs"]\nmod m;\n#[cfg(test)]\nmod a;\n#[cfg(test)]\nmod b;\n'; } > "$S/lib.rs"
lines x 4 > "$S/a.rs"; lines y 5 > "$S/b.rs"
expect 19 "both files of a module with two plain paths are counted"

fresh; { lines a 3; printf '// #[cfg(test)]\nmod t;\n/* #[cfg(test)] */ mod u;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"; lines u 6 > "$S/u.rs"
expect 16 "a #[cfg(test)] in a comment leaves the file counted"

# ---- what the text reader must not lose its place on

# A raw identifier is a declaration like another: gen.rs 5 is code of `r#gen`, though a test
# module declares it by its place too. lib 3 + mod + cfg, mod = 6.
fresh; { lines a 3; printf 'mod r#gen;\n#[cfg(test)]\nmod gen;\n'; } > "$S/lib.rs"; lines g 5 > "$S/gen.rs"
expect 11 "a file declared with a raw identifier is counted"

fresh; { lines a 3; printf '#[cfg(test)]\nmod r#gen;\n'; } > "$S/lib.rs"; lines g 5 > "$S/gen.rs"
expect 5 "a #[cfg(test)] mod r#name; file is not counted"

# The sub-module of a raw-identifier module, which an inline test module names too: lib 3 + 1; gen.rs 1; gen/sub.rs 5.
fresh; { lines a 3; printf 'mod r#gen;\n#[cfg(test)]\nmod gen {\n    mod sub;\n}\n'; } > "$S/lib.rs"; echo 'mod sub;' > "$S/gen.rs"
mkdir "$S/gen"; lines g 5 > "$S/gen/sub.rs"
expect 10 "the sub-module of a raw-identifier module is counted"

# A C string ends where it ends: cr"\" is one backslash, and c"\"" holds a quote. After each,
# a string holds the text of a test declaration and code declares the module. lib 3 + 5 lines; real.rs 5.
fresh; { lines a 3; printf 'pub const Z: &core::ffi::CStr = cr"\\";\nmod real; pub const Y: &str = "\n#[cfg(test)]\nmod real;\n";\n'; } > "$S/lib.rs"; lines r 5 > "$S/real.rs"
expect 13 "a raw C string does not put the reader out of step"

fresh; { lines a 3; printf 'pub const Z: &core::ffi::CStr = cr#"a"b\\"#;\nmod real; pub const Y: &str = "\n#[cfg(test)]\nmod real;\n";\n'; } > "$S/lib.rs"; lines r 5 > "$S/real.rs"
expect 13 "a raw C string with a # does not put the reader out of step"

fresh; { lines a 3; printf 'pub const Z: &core::ffi::CStr = c"\\"";\nmod real; pub const Y: &str = "\n#[cfg(test)]\nmod real;\n";\n'; } > "$S/lib.rs"; lines r 5 > "$S/real.rs"
expect 13 "a C string with an escaped quote does not put the reader out of step"

fresh; { lines a 3; printf '#[cfg(test)]\nuse std::fmt;\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 11 "a #[cfg(test)] on the item before leaves the file counted"

fresh; { lines a 3; printf 'mod t;\n'; } > "$S/lib.rs"; { echo '#![cfg(test)]'; lines t 5; } > "$S/t.rs"
expect 10 "a file with an inner #![cfg(test)] that code declares is counted"

# ---- include!

# lib 3 + include + cfg, mod = 6; gen.rs 5.
fresh; { lines a 3; printf 'include!("gen.rs");\n#[cfg(test)]\nmod gen;\n'; } > "$S/lib.rs"; lines g 5 > "$S/gen.rs"
expect 11 "a file a test module declares and code pulls in with include! is counted"

fresh; { lines a 3; printf 'include!("../tests/table.inc");\n'; } > "$S/lib.rs"; mkdir "$C/tests"; lines t 7 > "$C/tests/table.inc"
expect 11 "a file outside src without the .rs ending that code pulls in with include! is counted"

# In doubt: the include! stands in a test file, the file is counted as it was. lib 5, t out, gen 7.
fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; { lines t 5; printf 'include!("gen.rs");\n#[path = "gen.rs"]\nmod g;\n'; } > "$S/t.rs"
lines g 7 > "$S/gen.rs"
expect 12 "a file that test code pulls in with include! is counted"

# Data, not code: lib 3 + 2 statics + cfg, mod = 7; data.rs stays a test module file, blob.rs outside src is not counted.
fresh; { lines a 3; printf 'pub static D: &str = include_str!("data.rs");\npub static B: &[u8] = include_bytes!("../tests/blob.rs");\n#[cfg(test)]\nmod data;\n'; } > "$S/lib.rs"
lines d 5 > "$S/data.rs"; mkdir "$C/tests"; lines b 7 > "$C/tests/blob.rs"
expect 7 "include_str! and include_bytes! do not make a file counted"

fresh; { lines a 3; printf 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n'; } > "$S/lib.rs"
refused "an include! that is not one string fails the check"

fresh; { lines a 3; printf '#[path = concat!("a", ".rs")]\nmod a;\n'; } > "$S/lib.rs"; lines x 4 > "$S/a.rs"
refused "a #[path] that is not one string fails the check"

# ---- macros

# The macro drops the attribute, so hidden.rs 9 is compiled in every build. lib 3 + 2.
fresh; { lines a 3; printf 'macro_rules! strip { (#[$m:meta] $($rest:tt)*) => { $($rest)* } }\nstrip! { #[cfg(test)] mod hidden; }\n'; } > "$S/lib.rs"; lines h 9 > "$S/hidden.rs"
expect 14 "a #[cfg(test)] mod inside a macro call's braces is counted"

fresh; { lines a 3; printf 'macro_rules! strip { (#[$m:meta] $($rest:tt)*) => { $($rest)* } }\nstrip!( #[cfg(test)] mod hidden; );\n'; } > "$S/lib.rs"; lines h 9 > "$S/hidden.rs"
expect 14 "a #[cfg(test)] mod inside a macro call's parentheses is counted"

# Over several lines, with an inline module: lib 3 + macro 1 + call 7 = 11; hidden/x.rs 9.
fresh; { lines a 3; printf 'macro_rules! strip { (#[$m:meta] $($rest:tt)*) => { $($rest)* } }\nstrip! {\n    #[cfg(test)]\n    mod hidden {\n        mod x;\n    }\n}\n'; } > "$S/lib.rs"
mkdir "$S/hidden"; lines h 9 > "$S/hidden/x.rs"
expect 19 "an inline #[cfg(test)] module inside a macro call is counted with its file"

# After the call the attribute is one again: lib 3 + 2 + cfg, mod = 7; a.rs 4; t.rs is test code.
fresh; { lines a 3; printf 'macro_rules! pass { ($($i:item)*) => { $($i)* } }\npass! { #[cfg(test)] mod a; }\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; lines x 4 > "$S/a.rs"; lines t 5 > "$S/t.rs"
expect 11 "a #[cfg(test)] mod after a macro call is not counted"

fresh; { lines a 3; printf 'macro_rules! decl { ($($n:ident),*) => { $(mod $n;)* } }\ndecl!(a);\n#[cfg(test)]\n#[path = "a.rs"]\nmod a_again;\n'; } > "$S/lib.rs"; lines x 5 > "$S/a.rs"
refused "a macro that writes a mod fails the check" "src/lib.rs:4:"

fresh; { lines a 3; printf 'mod m;\n'; } > "$S/lib.rs"; { lines m 2; printf 'macro_rules! inc {\n    ($f:literal) => { include!($f); }\n}\npub(crate) use inc;\n'; } > "$S/m.rs"
refused "a macro that writes an include! fails the check" "src/m.rs:3:"

fresh; { lines a 3; printf 'macro_rules! p { ($f:literal, $i:item) => { #[path = $f] $i } }\np!("t.rs", mod viapath;);\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
refused "a macro that writes a #[path] fails the check" "src/lib.rs:4:"

fresh; { lines a 3; printf 'use std::include as pull;\npull!("gen.rs");\n#[cfg(test)]\nmod gen;\n'; } > "$S/lib.rs"; lines g 5 > "$S/gen.rs"
refused "an import of include under another name fails the check" "src/lib.rs:4:"

fresh; { lines a 3; printf 'use std::{\n    fmt,\n    include as pull,\n};\npull!("../data/gen.inc");\n'; } > "$S/lib.rs"; mkdir "$C/data"; lines g 5 > "$C/data/gen.inc"
refused "an import of include under another name inside a list fails the check" "src/lib.rs:4:"

# In a test file a macro can only write into test builds: lib 3 + 2; t.rs is not counted.
fresh; { lines a 3; printf '#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"
{ lines t 5; printf 'macro_rules! decl { ($n:ident) => { mod $n; } }\nuse std::include as pull;\n'; } > "$S/t.rs"
expect 5 "a macro that writes a mod in a test file does not fail the check"

# Words that are not what they look like: a metavariable called $mod, a name that holds mod, a
# `path =` outside an attribute, a `!` that negates. lib 3 + 4 + cfg, mod = 9; t.rs is test code.
fresh; { lines a 3; printf 'macro_rules! k { ($mod:ident, $path:expr) => { pub fn $mod() -> bool { let path = $path; let modulus = !path; modulus } } }\nk!(f, true);\npub fn g(x: bool) -> u8 { if !x { 1 } else { 0 } }\npub fn h(x: bool) -> bool { !(x) }\n#[cfg(test)]\nmod t;\n'; } > "$S/lib.rs"; lines t 5 > "$S/t.rs"
expect 9 "a macro that writes no mod, include! or #[path] does not fail the check"
exit $fail
