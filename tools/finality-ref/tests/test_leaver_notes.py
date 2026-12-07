"""The notes of the V-F5 election_check records that hold a jailed and a resigned seated validator name the
validator that leaves, and the stored output agrees with the note."""
import unittest

from finality_ref import vectors


class LeaverNotes(unittest.TestCase):
    def test_the_note_of_a_mixed_record_names_the_leaver_of_its_output(self):
        mixed = [r for r in vectors.gen_f5_sc3()
                 if r["op"] == "election_check" and r["input"]["jailed"] and "resigned" in r["note"]]
        self.assertGreaterEqual(len(mixed), 2)
        for r in mixed:
            leaver = r["output"]["change"][0]
            self.assertIn(leaver, r["input"]["jailed"], r["note"])
            self.assertIn("the jailed one leaves first", r["note"])
            self.assertNotIn("resigned one is lower and leaves first", r["note"])


if __name__ == "__main__":
    unittest.main()
