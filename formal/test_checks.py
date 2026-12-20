"""Verify proof inventory controls without depending on a real verifier."""

import unittest

from formal.check import BINDING, PACKET, SCHEDULE, render, schedule, validate


class GuardTests(unittest.TestCase):
    """Reject incomplete results. This does not verify the underlying protocol."""

    def test_gate(self) -> None:
        """Reject missing, extra, inconclusive, changed or unreachable results."""
        for rules in (BINDING, PACKET, SCHEDULE):
            good = "\n".join(rules)
            validate(good, rules)
            for bad in (
                "",
                "\n".join(rules[1:]),
                good + "\n" + rules[0],
                good.replace(" is true.", " cannot be proved."),
                good.replace(" is true.", " is false."),
                good.replace(" is false.", " is true."),
                "Warning: uncertain\n" + good,
            ):
                with self.assertRaises(ValueError):
                    validate(bad, rules)

    def test_roster(self) -> None:
        """Check every exposure position. Does not inspect cryptographic arithmetic."""
        for n in range(2, 33):
            for i in range(n):
                instance = schedule(n, i)
                self.assertNotIn("@", instance)
                self.assertEqual(instance.count("out(net,z"), n - 1)
                self.assertNotIn(f"out(net,z{i});", instance)
                self.assertIn("root((" + ",".join(f"z{j}" for j in range(n)) + ")", instance)
        for n in (2, 3):
            for i in range(n):
                model = render(n, "except-m", i, "ed")
                self.assertNotIn("@", model)
                for j in range(n):
                    self.assertIn(f"out(net,m{j});", model)
                    self.assertEqual(f"out(net,x{j});" in model, j != i)
                self.assertIn("out(net,ed);", model)
                self.assertNotIn("out(net,ml);", model)
