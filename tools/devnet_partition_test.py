#!/usr/bin/env python3
"""Tests of tools/devnet_partition.py, over a devnet tree of plain files in a temporary directory (the manifest and
each node's `config/app.json` as `heartwood devnet init` writes them). No node, relay or process is started.

    python3 -W error -B tools/devnet_partition_test.py
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import devnet_partition as P  # noqa: E402

TOOL = os.path.join(HERE, "devnet_partition.py")


def address(k):
    return f"127.0.0.{10 + k}"


class Tree:
    """A five-node devnet tree whose relays each name `node<k>/partition.deny` (unless told otherwise)."""

    def __init__(self, nodes=5, deny=None, access=None):
        self.root = tempfile.mkdtemp(prefix="devnet-partition-")
        self.nodes = nodes
        deny = deny or {}
        access = access or {}
        entries = []
        for k in range(1, nodes + 1):
            os.makedirs(os.path.join(self.root, f"node{k}", "config"))
            devnet = {"addressing": "alias", "address": address(k)}
            path = deny.get(k, self.deny(k))
            if path is not None:
                devnet["denyFile"] = path
            # A forger without failover sends from its relay's own address.
            options = {"remoteAccess": access.get(k, [address(k)]), "devnet": devnet}
            p2p = {"package": "heartwood-p2p", "options": options}
            app = {"core": {"plugins": []}, "relay": {"plugins": [{"package": "heartwood-logger"}, p2p]},
                   "forger": {"plugins": []}}
            with open(os.path.join(self.root, f"node{k}", "config", "app.json"), "w", encoding="utf-8") as handle:
                json.dump(app, handle)
            entries.append({"node": k, "address": address(k), "forgerAddress": address(k), "nodeId": "00" * 32})
        with open(os.path.join(self.root, "devnet.json"), "w", encoding="utf-8") as handle:
            json.dump({"format": 1, "network": "devnet", "nodes": entries}, handle)

    def deny(self, k):
        return os.path.join(self.root, f"node{k}", "partition.deny")

    def lines(self, k):
        with open(self.deny(k), encoding="utf-8") as handle:
            return handle.read().splitlines()

    def run(self, *words):
        out, err = io.StringIO(), io.StringIO()
        code = P.run(list(words), out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def remove(self):
        shutil.rmtree(self.root)


class PartitionTest(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()

    def tearDown(self):
        self.tree.remove()

    def test_apply_writes_each_side_the_other_sides_relays(self):
        code, out, err = self.tree.run("apply", "--dir", self.tree.root, "--isolate", "1,3")
        self.assertEqual((code, err), (0, ""))
        side = [address(2), address(4), address(5)]
        for k in (1, 3):
            self.assertEqual(self.tree.lines(k), side)
        for k in (2, 4, 5):
            self.assertEqual(self.tree.lines(k), [address(1), address(3)])
        self.assertEqual(out.splitlines()[0], f"node1 {address(1)} denies {' '.join(side)}")
        self.assertEqual(len(out.splitlines()), 5)
        # A second cut replaces the first.
        self.assertEqual(self.tree.run("apply", "--dir", self.tree.root, "--isolate", "5")[0], 0)
        self.assertEqual(self.tree.lines(1), [address(5)])
        self.assertEqual(self.tree.lines(5), [address(k) for k in (1, 2, 3, 4)])

    def test_heal_empties_every_file_and_is_idempotent(self):
        self.tree.run("apply", "--dir", self.tree.root, "--isolate", "2")
        for _ in range(2):
            code, out, _ = self.tree.run("heal", "--dir", self.tree.root)
            self.assertEqual(code, 0)
            for k in range(1, 6):
                self.assertEqual(self.tree.lines(k), [])
                self.assertIn(f"node{k} {address(k)} denies nothing", out)

    def test_a_node_without_a_deny_file_refuses_apply(self):
        tree = Tree(deny={4: None})
        try:
            for words in (("apply", "--dir", tree.root, "--isolate", "1"), ("heal", "--dir", tree.root)):
                code, out, err = tree.run(*words)
                self.assertEqual((code, out), (P.REFUSED, ""))
                self.assertIn("node4 has no deny file", err)
            for k in (1, 2, 3, 5):
                self.assertFalse(os.path.exists(tree.deny(k)))
        finally:
            tree.remove()
        relative = Tree(deny={2: "node2/partition.deny"})
        try:
            code, _, err = relative.run("apply", "--dir", relative.root, "--isolate", "1")
            self.assertEqual(code, P.REFUSED)
            self.assertIn("node2 has no deny file", err)
        finally:
            relative.remove()

    def test_two_nodes_sharing_one_deny_file_are_refused(self):
        app = os.path.join(self.tree.root, "node3", "config", "app.json")
        with open(app, encoding="utf-8") as handle:
            text = handle.read()
        with open(app, "w", encoding="utf-8") as handle:
            handle.write(text.replace(json.dumps(self.tree.deny(3)), json.dumps(self.tree.deny(1))))
        code, _, err = self.tree.run("apply", "--dir", self.tree.root, "--isolate", "1")
        self.assertEqual(code, P.REFUSED)
        self.assertIn("node3 and node1 share the deny file", err)
        self.assertFalse(os.path.exists(self.tree.deny(1)))

    def test_no_remote_access_address_is_ever_written(self):
        # Node 2's forger fails over to node 1's relay from node 2's relay address: node 1 never denies it.
        tree = Tree(access={1: [address(1), address(2)]})
        try:
            code, out, err = tree.run("apply", "--dir", tree.root, "--isolate", "1")
            self.assertEqual((code, out), (P.REFUSED, ""))
            self.assertIn(f"node1 lists {address(2)} in remoteAccess", err)
            for k in range(1, 6):
                self.assertFalse(os.path.exists(tree.deny(k)))
            # A cut that keeps nodes 1 and 2 on one side writes no forger's address anywhere.
            self.assertEqual(tree.run("apply", "--dir", tree.root, "--isolate", "1,2")[0], 0)
            for k in range(1, 6):
                access = [address(1), address(2)] if k == 1 else [address(k)]
                self.assertFalse(set(tree.lines(k)) & set(access))
        finally:
            tree.remove()

    def test_a_node_not_of_the_devnet_is_refused(self):
        for isolate in ("6", "0", "1,6", "one", "", "1,2,3,4,5"):
            code, out, err = self.tree.run("apply", "--dir", self.tree.root, "--isolate", isolate)
            self.assertEqual((code, out), (P.REFUSED, ""), isolate)
            self.assertIn("refused", err)
        for k in range(1, 6):
            self.assertFalse(os.path.exists(self.tree.deny(k)))

    def test_files_are_replaced_whole(self):
        with open(self.tree.deny(1), "w", encoding="utf-8") as handle:
            handle.write(f"{address(2)}\n")
        before = os.stat(self.tree.deny(1)).st_ino
        self.assertEqual(self.tree.run("apply", "--dir", self.tree.root, "--isolate", "1")[0], 0)
        self.assertNotEqual(os.stat(self.tree.deny(1)).st_ino, before)
        leftovers = [name for name in os.listdir(os.path.join(self.tree.root, "node1")) if "tmp" in name]
        self.assertEqual(leftovers, [])

    def test_a_devnet_that_cannot_be_read_is_an_io_error(self):
        empty = tempfile.mkdtemp(prefix="devnet-partition-")
        try:
            code, _, err = Tree.run(self.tree, "heal", "--dir", empty)
            self.assertEqual(code, P.IO_ERROR)
            self.assertIn("devnet.json", err)
        finally:
            shutil.rmtree(empty)

    def test_the_tool_is_one_executable_word(self):
        self.assertTrue(os.access(TOOL, os.X_OK))
        done = subprocess.run([TOOL, "apply", "--dir", self.tree.root, "--isolate", "4"], capture_output=True,
                              text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.tree.lines(4), [address(k) for k in (1, 2, 3, 5)])
        done = subprocess.run([TOOL, "apply", "--dir", self.tree.root, "--isolate", "9"], capture_output=True,
                              text=True, check=False)
        self.assertEqual(done.returncode, P.REFUSED)
        done = subprocess.run([TOOL, "heal", "--dir", self.tree.root], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0)
        self.assertEqual(self.tree.lines(4), [])


if __name__ == "__main__":
    unittest.main()
