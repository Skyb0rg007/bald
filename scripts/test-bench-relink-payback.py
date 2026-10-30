#!/usr/bin/env python3
"""Guard accounting of complete payback sequences, including recovery."""
import runpy
from pathlib import Path
import unittest

sequence = runpy.run_path(str(Path(__file__).with_name("bench-relink-payback.py")))["edit_sequence"]


class Sequences(unittest.TestCase):
    def test_bursts_include_every_learning_edit_and_immediate_recovery(self):
        for count in [2, 4, 8, 16]:
            steps = sequence(count, "burst")
            self.assertEqual(len(steps), count + 4)
            self.assertEqual(sum(phase == "training" for phase, _ in steps), count)
            self.assertEqual([variant for _, variant in steps[count:]], ["null", "null", "local", "null"])
            self.assertEqual([v for _, v in steps[:count]], ["resize", "base"] * (count // 2))

    def test_existing_sequences_keep_their_evaluation_steps(self):
        self.assertEqual(len(sequence(8, "broad")), 20)
        self.assertEqual([v for _, v in sequence(8, "phase-shift")[8:]],
                         ["resize", "null", "base", "null", "local", "null", "null", "null"])

    def test_unchanged_tail_keeps_the_full_cost_of_every_broad_edit(self):
        for count in [4, 16]:
            steps = sequence(count, "unchanged")
            self.assertEqual(len(steps), count + 4)
            self.assertEqual(steps[:count], sequence(count, "burst")[:count])
            self.assertEqual(steps[count:], [("evaluation", "null")] * 4)


if __name__ == "__main__":
    unittest.main()
