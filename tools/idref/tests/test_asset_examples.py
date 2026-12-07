"""The worked examples of the three asset files are recomputed by the asset reference model (`tools/seedbed-model`), not by the
identity reference: `assets.md` (18 blocks), `asset-metadata.md` (1) and `verified-assets.md` (1).

`EveryExampleIsChecked` in `test_docs.py` requires every `example NAME` block outside the four files of the example calculator
to be named in a test. The names below are those twenty blocks. Each one is rendered by the model and compared with the text, so
a block that the model does not know, or that differs from what it computes, fails here; and the set of names has to be the
set of blocks in the three files, so a block that is added or removed without the model fails too."""

import contextlib
import io
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "..", "docs", "spec")
MODEL = os.path.join(HERE, "..", "..", "seedbed-model")

FILES = {
    "assets.md": ("last_slot", "unicode_table", "asset_create_body", "time_lock", "time_lock_claim", "htlc", "offer", "swap_sizes",
                  "limits", "native_asset_id", "signing_message_shape", "offer_file", "entry_minimum", "fee_constants", "fees",
                  "digest_sections", "body_bounds", "asset_exit"),
    "asset-metadata.md": ("metadata_document",),
    "verified-assets.md": ("verified_list",),
}
BLOCK = re.compile(r"^```example (\S+)\n(.*?)^```", re.S | re.M)


def model_examples():
    sys.path.insert(0, os.path.abspath(MODEL))
    try:
        from seedbed import examples
    finally:
        sys.path.pop(0)
    return examples


class AssetExamplesAreRecomputedByTheSeedbedModel(unittest.TestCase):
    def blocks(self, fname):
        with open(os.path.join(SPEC, fname), encoding="utf-8") as fh:
            return {m.group(1): m.group(2).rstrip("\n") for m in BLOCK.finditer(fh.read())}

    def test_the_names_are_the_blocks_of_the_three_files(self):
        for fname, names in FILES.items():
            self.assertEqual(sorted(self.blocks(fname)), sorted(names), fname)
        self.assertEqual(sum(len(n) for n in FILES.values()), 20)

    def test_the_names_are_not_blocks_of_any_other_file(self):
        # a quoted name satisfies EveryExampleIsChecked wherever the block is: a block of the same name in another file would pass unread
        names = {n for ns in FILES.values() for n in ns}
        clash = []
        for fname in sorted(os.listdir(SPEC)):
            if fname.endswith(".md") and fname not in FILES:
                with open(os.path.join(SPEC, fname), encoding="utf-8") as fh:
                    clash += ["%s: %s" % (fname, n) for n in re.findall(r"^```example (\S+)$", fh.read(), re.M) if n in names]
        self.assertEqual(clash, [])

    def test_every_block_equals_what_the_model_computes(self):
        ex = model_examples()
        for fname, names in FILES.items():
            blocks = self.blocks(fname)
            for name in names:
                self.assertIn(name, ex.EXAMPLES, "%s: %s is not an example of the model" % (fname, name))
                self.assertEqual(blocks[name], ex.render(name), "%s: %s" % (fname, name))

    def test_the_check_of_the_model_passes_on_the_three_files(self):
        ex = model_examples()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = ex.main(["check"])
        self.assertEqual((code, out.getvalue().strip()), (0, "examples ok: 20"))


if __name__ == "__main__":
    unittest.main()
