"""Exercise the complete update_plan test binary alone and in competing processes."""

import json
import os
import platform
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def build_binary():
    """Use Cargo's exact executable even when old builds share the directory."""
    build = subprocess.run(
        ["cargo", "test", "--locked", "-p", "heartwood-cli", "--test", "update_plan",
         "--no-run", "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE, text=True, check=True,
    )
    (binary,) = (
        event["executable"] for event in map(json.loads, build.stdout.splitlines())
        if event.get("executable") and event["target"]["name"] == "update_plan"
    )
    return Path(binary).resolve()


def exercise(binary, trial):
    with tempfile.TemporaryDirectory(prefix=f"update-plan-{trial}-", dir=binary.parent) as home:
        env = dict(os.environ, HOME=home, TMPDIR=home)
        for key in ("CONFIG_HOME", "DATA_HOME", "STATE_HOME", "CACHE_HOME", "RUNTIME_DIR"):
            directory = Path(home, key)
            directory.mkdir(mode=0o700)
            env[f"XDG_{key}"] = str(directory)
        run = subprocess.run(
            [binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if run.returncode:
            raise RuntimeError(f"update_plan {trial} exit {run.returncode}\n{run.stdout}")
        summary = next(line for line in run.stdout.splitlines() if line.startswith("test result:"))
        return summary.partition("; finished in")[0]


def main():
    binary = build_binary()
    print(f"update_plan on {platform.system()} {platform.release()} {platform.machine()}", flush=True)
    for workers, runs in [(1, 4), (4, 80)]:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            trials = (f"{workers}x-{n}" for n in range(runs))
            results = list(pool.map(lambda trial: exercise(binary, trial), trials))
        if len(set(results)) != 1:
            raise RuntimeError(f"Inconsistent update_plan results with {workers} workers: {results}")
        mode = "serially" if workers == 1 else f"with {workers} workers"
        print(f"update_plan ran in {runs} independent homes {mode}. Each {results[0]}", flush=True)


if __name__ == "__main__":
    main()
