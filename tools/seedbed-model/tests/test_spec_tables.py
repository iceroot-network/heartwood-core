"""The prose tables of docs/spec/assets.md against the model's parameters.

The worked examples are checked by `examples check`; the tables of sections 2, 7 and 8 are not examples, so a change
to one of them (or to the model) would otherwise go unnoticed. These tests read the tables and compare them with
`params.py` and `milestones.py`.
"""

import os
import pathlib
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import milestones, params  # noqa: E402
from seedbed.base import Refusal  # noqa: E402

SPEC = pathlib.Path(__file__).resolve().parents[3] / "docs" / "spec" / "assets.md"


def section(title):
    text = SPEC.read_text()
    start = text.index(title)
    end = text.find("\n## ", start + 1)
    return text[start:end if end > 0 else len(text)]


def rows(block):
    """The cells of every row of the first table of `block` that has a separator line, without the header."""
    out, seen = [], False
    for line in block.splitlines():
        if line.startswith("|"):
            if set(line.replace("|", "").strip()) <= set("-: "):
                seen = True
                continue
            if seen:
                out.append([c.strip() for c in line.strip().strip("|").split("|")])
        elif seen and out:
            break
    return out


def ticks(cell):
    return re.findall(r"`([^`]+)`", cell)


class OperationsTable(unittest.TestCase):
    def setUp(self):
        self.rows = rows(section("## 2. The operations"))

    def test_thirteen_operations_with_the_model_type_numbers(self):
        self.assertEqual(len(self.rows), 13)
        self.assertEqual(len(params.OPS), 13)
        for r in self.rows:
            group, typ = (int(x) for x in r[0].split("/"))
            name = ticks(r[1])[0].lower()
            self.assertIn(name, params.OPS, name)
            self.assertEqual(params.OPS[name][:2], (group, typ), name)
            self.assertEqual(params.OPS[name][2], ticks(r[2])[0], name)

    def test_feature_keys(self):
        for r in self.rows:
            name = ticks(r[1])[0].lower()
            self.assertEqual("seedbed." + params.FEATURE_OF[name], ticks(r[4])[0], name)

    def test_pause_column(self):
        for r in self.rows:
            name = ticks(r[1])[0].lower()
            self.assertEqual(r[6] == "admitted", name in params.PAUSE_ADMITTED, name)
            self.assertIn(r[6], ("admitted", "refused"))

    def test_fee_units(self):
        for r in self.rows:
            name = ticks(r[1])[0].lower()
            self.assertEqual(r[5] == "one per entry", name == "time_lock_transfer", name)
            self.assertIn(r[5], ("1", "one per entry"))


class MilestoneTable(unittest.TestCase):
    def setUp(self):
        self.rows = {ticks(r[0])[0]: r for r in rows(section("## 7. Milestone keys and parameters"))}

    def test_values_of_the_networks(self):
        p = params.Params()
        self.assertEqual(self.rows["timeLocks.maxEntries"][4:], [str(p.max_entries)] * 2)
        self.assertEqual(self.rows["timeLocks.minEntryWholeUnits"][4:], [str(p.min_entry_whole_units)] * 2)
        lock = self.rows["htlc.minLockBlocks"]
        self.assertEqual(lock[4], str(p.min_lock_blocks))
        self.assertEqual(lock[5], str(milestones.PUBLIC_MIN_LOCK))
        self.assertIn(f"at least {milestones.PUBLIC_MIN_LOCK} on the public networks", lock[3])
        self.assertEqual(sorted(k for k in self.rows if k.startswith("seedbed.")), sorted("seedbed." + f for f in set(params.FEATURE_OF.values())))

    def test_names_of_the_config_object(self):
        """The ten names of the identity layer that the text of rule 6 lists are the ones the loader accepts, beside the thirteen:
        twenty-three in all, the names `config.md` lists."""
        text = section("## 7. Milestone keys and parameters")
        m = re.search(r"are the twenty-three that `config\.md` lists: the ten of the identity layer \((.*?)\)\s+and the thirteen of section 8", text, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(tuple(ticks(m.group(1))), milestones.CONFIG_ADDON_NAMES)
        self.assertEqual(len(set(milestones.CONFIG_ADDON_NAMES) | {v[2] for v in params.OPS.values()}), 23)
        full = milestones.devnet_entry(1, ["assets", "timeLocks", "htlc", "swaps"])
        full["set"].update(milestones.ENFORCING)
        for name in milestones.CONFIG_ADDON_NAMES:
            e = {"height": 1, "set": {**full["set"], milestones.ADDON_PREFIX + name: 85}}
            self.assertIsNone(milestones.check(27668, [e]), name)
        e = {"height": 1, "set": {**full["set"], milestones.ADDON_PREFIX + "transfers": 85}}
        with self.assertRaises(Refusal) as cm:
            milestones.check(27668, [e])
        self.assertEqual(cm.exception.code, "unknown_key")


class SurchargeTable(unittest.TestCase):
    def test_surcharges(self):
        got = {}
        for r in rows(section("## 8. Fees")):
            if len(r) != 4:
                continue
            keys = ticks(r[1])
            cell = r[2]
            if keys == ["the keys of `fees.md`"] or "unchanged" in cell:
                continue
            m = re.match(r"(\d+) ROOT", cell)
            amount = int(m.group(1)) if m else 0
            for k in keys:
                got[k] = amount
        self.assertEqual(got, params.SURCHARGE_ROOT)


if __name__ == "__main__":
    unittest.main()
