#!/usr/bin/env python3
"""Build the stock x86-64 Linux node, check its paths and print inputs for BUILD-INFO.txt."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
TARGET = "x86_64-unknown-linux-gnu"


def version(*command):
    return subprocess.check_output(command, text=True).splitlines()[0]


def build_env(env, root, cargo, target):
    # Longest prefix first for GCC, last for rustc (target can be under the checkout).
    maps = sorted(((root, "/src/heartwood"), (cargo, "/cargo"), (target, "/build")),
                  key=lambda pair: len(str(pair[0])), reverse=True)
    if any(re.search(r"\s|=", str(path)) for path, _ in maps):
        raise ValueError("use build paths without whitespace or '='")
    flags = "-C link-arg=-Wl,--threads=4"
    rust = " ".join(f"--remap-path-prefix={path}={alias}" for path, alias in reversed(maps))
    native = " ".join(f"-ffile-prefix-map={path}={alias}" for path, alias in maps)
    return dict(env, CARGO_HOME=str(cargo), CARGO_TARGET_DIR=str(target), CC="gcc", CXX="g++",
                AR="ar", CFLAGS=native, CXXFLAGS=native, RUSTFLAGS=f"{flags} {rust}",
                LC_ALL="C", TZ="UTC")


def verify(binary, paths, expected):
    prefixes = {*paths, Path("/home"), Path("/root"), Path.home()}
    if any(os.fsencode(prefix) + b"/" in binary for prefix in prefixes):
        raise ValueError("binary contains a local build path")
    digest = hashlib.sha256(binary).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError(f"binary_sha256 mismatch (built {digest})")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect", help="binary_sha256 from the verified archive")
    args = parser.parse_args()
    os.chdir(ROOT)
    if f"host: {TARGET}" not in subprocess.check_output(["rustc", "-vV"], text=True).splitlines():
        raise ValueError(f"requires native {TARGET}")
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
    env = build_env(os.environ, ROOT, cargo, target)
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "heartwood-core"],
                   check=True, env=env)
    digest = verify((target / "release/heartwood").read_bytes(), (ROOT, cargo, target), args.expect)
    print("build_recipe: tools/release/rebuild_linux.py")
    lld = Path(version("rustc", "--print", "sysroot")) / "lib/rustlib" / TARGET / "bin/gcc-ld/ld.lld"
    for key, command in (("rustc", ["rustc", "-V"]), ("cargo", ["cargo", "-V"]),
                         ("gcc", ["gcc", "--version"]), ("lld", [str(lld), "--version"]),
                         ("ar", ["ar", "--version"]), ("libc", ["getconf", "GNU_LIBC_VERSION"])):
        print(f"{key}: {version(*command)}")
    print(f"binary_sha256: {digest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
