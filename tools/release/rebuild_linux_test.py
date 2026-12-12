#!/usr/bin/env python3
"""Offline checks for the Linux build recipe and the notices in a four-file node archive."""

import hashlib
import io
from pathlib import Path
import re
import tarfile
import unittest

from rebuild_linux import ROOT, build_env, verify


class RebuildTests(unittest.TestCase):
    def test_both_compilers_remap_the_workspace_registry_and_output(self):
        for name in ("first", "second"):
            root = Path("/home") / name / "node"
            cargo, target = root.parent / ".cargo", root / "target"
            env = build_env({}, root, cargo, target)
            for path, alias in [(cargo, "/cargo"), (root, "/src/heartwood"), (target, "/build")]:
                self.assertIn(f"--remap-path-prefix={path}={alias}", env["RUSTFLAGS"])
                self.assertIn(f"-ffile-prefix-map={path}={alias}", env["CFLAGS"])
            self.assertEqual(env["CFLAGS"], env["CXXFLAGS"])
            self.assertLess(env["CFLAGS"].index(str(target)), env["CFLAGS"].index(f"{root}="))

    def test_rejects_a_changed_digest_or_any_build_prefix(self):
        digest = hashlib.sha256(b"stock").hexdigest()
        self.assertEqual(verify(b"stock", [], digest), digest)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            verify(b"other", [], digest)
        for path in (b"/home", b"/root", b"/builds/host"):
            with self.assertRaisesRegex(ValueError, "local build path"):
                verify(b"\0" + path + b"/file.rs", [Path("/builds/host")], None)

    def test_testnet_instructions_point_to_the_current_release_and_guide(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("https://github.com/iceroot-network/heartwood-core/releases/latest)", readme)
        self.assertIn("https://docs.iceroot.com/network/run-a-testnet-node/)", readme)
        self.assertNotIn("ahead of block production", readme)
        self.assertNotIn("no public testnet or mainnet has launched", readme)

    def test_archive_notice_resolves_both_supplements_at_the_build_commit(self):
        data = io.BytesIO()
        commit = "ab" * 20
        files = {"heartwood": b"binary", "BUILD-INFO.txt": f"commit: {commit}\n".encode(),
                 "LICENSE": (ROOT / "LICENSE").read_bytes(), "NOTICE": (ROOT / "NOTICE").read_bytes()}
        with tarfile.open(fileobj=data, mode="w") as archive:
            for name, body in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
        data.seek(0)
        with tarfile.open(fileobj=data) as archive:
            with archive.extractfile("BUILD-INFO.txt") as info, archive.extractfile("NOTICE") as notice:
                revision = re.search(r"^commit: ([0-9a-f]{40})$", info.read().decode(), re.M)[1]
                links = notice.read().decode().replace("<commit>", revision).split()
        for name in ("ADDITIONAL_TERMS.md", "TRADEMARK.md"):
            self.assertIn(f"https://github.com/iceroot-network/heartwood-core/blob/{commit}/{name}", links)
            self.assertGreater((ROOT / name).stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
