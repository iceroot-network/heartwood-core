"""names.md section 4: the banned-words list and its dictionary check."""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import banned as B  # noqa: E402
from idref import model as M  # noqa: E402


class ListAndChecker(unittest.TestCase):
    def test_the_shipped_list_has_no_problems(self):
        roots = B.load_list()
        self.assertEqual(B.list_problems(roots), [])
        self.assertTrue(50 <= len(roots) <= 150)
        self.assertIn("scammer", roots)

    def test_comments_and_blank_lines(self):
        self.assertEqual(B.parse_list("# c\n\nabcd\n  efgh  \n#x\n"), ["abcd", "efgh"])

    def test_list_problems(self):
        base = ["r%s" % chr(97 + i % 26) * 2 + chr(97 + i // 26) * 2 for i in range(60)]
        self.assertEqual(B.list_problems(sorted(set(base))), [])
        self.assertTrue(B.list_problems(["abcd", "abcd"] + base))
        self.assertTrue(B.list_problems(["abc"] + base))             # too short
        self.assertTrue(B.list_problems(["Abcdef"] + base))          # not lowercase
        self.assertTrue(B.list_problems(["abcd", "abcde"] + base))   # one inside the other
        self.assertTrue(B.list_problems(base[:10]))                  # too few

    def test_matching_is_a_substring_test(self):
        roots = ["scammer"]
        for name in (b"scammer", b"xscammerx", b"scammerx", b"xscammer"):
            self.assertEqual(B.banned_root(name, roots), "scammer", name)
        for name in (b"scamme", b"scammr", b"scamer", b""):
            self.assertIsNone(B.banned_root(name, roots), name)

    def test_the_model_uses_the_same_test(self):
        cfg = M.Config(banned_roots=tuple(B.load_list()))
        m = M.ChainModel(cfg)
        st = M.State()
        with self.assertRaises(M.Refusal) as c:
            m.check_new_name(st, b"xscammerx", 2)
        self.assertEqual(c.exception.code, "name_banned")
        m.check_new_name(st, b"scamme", 2)

    def test_dictionary_hits(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "words.txt")
            with open(path, "w") as fh:
                fh.write("Scunthorpe\nscammers cats\nthe quick brown fox\n")
            words = B.read_dictionary(path)
            self.assertIn("scammers", words)
            found = B.hits(["scammer", "cunt", "xyzz"], words)
            self.assertEqual(sorted(found), ["cunt", "scammer"])   # a place name holds a root
            self.assertEqual(B.hits(["scunx"], words), {})


if __name__ == "__main__":
    unittest.main()
