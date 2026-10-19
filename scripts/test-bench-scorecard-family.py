#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Regression checks for canonical suite-wide claims; no corpus required."""
import unittest

from script_support import load_script


scorecard = load_script("test-bench-scorecard.py").load_scorecard()


def row(p, *, look=4, verdict="win"):
    return {
        "rounds": look, "max_rounds": scorecard.HEADLINE_ROUNDS,
        "comparisons": {"wild": {"p": {"win": p, "loss": 1.0}, "verdict": verdict}},
    }


class FamilyTests(unittest.TestCase):
    def test_early_look_spends_its_predeclared_share(self):
        rows = [row(1e-8), row(0.005)]
        result = scorecard.headline_family_verdicts(rows)
        self.assertEqual(result["wins"], 1)
        self.assertAlmostEqual(rows[1]["comparisons"]["wild"]["family_p"]["win"], 0.05)

    def test_directions_share_one_family(self):
        # Either direction could have been selected at each of the two cells.
        # Separate direction families would wrongly accept these two wins.
        result = scorecard.headline_family_verdicts([row(0.0015), row(0.0015)])
        self.assertEqual((result["wins"], result["losses"]), (0, 0))

    def test_family_cannot_override_an_inconclusive_interval(self):
        sample = row(0.0, look=16, verdict="inconclusive")
        result = scorecard.headline_family_verdicts([sample])
        self.assertEqual(result["wins"], 0)
        self.assertEqual(sample["comparisons"]["wild"]["family_verdict"], "not established")

    def test_clear_wins_and_losses_remain_available(self):
        samples = [row(1e-8), row(1.0, look=16, verdict="loss")]
        samples[1]["comparisons"]["wild"]["p"]["loss"] = 1e-8
        result = scorecard.headline_family_verdicts(samples)
        self.assertEqual((result["wins"], result["losses"]), (1, 1))

    def test_an_undeclared_stopping_look_is_rejected(self):
        with self.assertRaises(ValueError):
            scorecard.headline_family_verdicts([row(1e-8, look=12)])


if __name__ == "__main__":
    unittest.main()
