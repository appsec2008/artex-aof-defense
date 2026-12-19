import copy, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from todo_integrity import TodoChain

STEPS = ["recon", "validate", "report"]
make = lambda: TodoChain(STEPS, quiet_window_seconds=600, created_at=0.0)

class TestTodo(unittest.TestCase):
    def test_in_order_completion_verifies(self):
        c = make()
        for i, s in enumerate(STEPS): c.advance(s, "agent1", ts=100.0 * (i + 1))
        self.assertTrue(c.complete); self.assertEqual(c.verify(), (True, []))
    def test_skip_rejected(self):
        with self.assertRaises(ValueError): make().advance("validate", "a", ts=1.0)
    def test_repeat_rejected(self):
        c = make(); c.advance("recon", "a", ts=1.0)
        with self.assertRaises(ValueError): c.advance("recon", "a", ts=2.0)
    def test_edited_record_detected(self):
        c = make(); c.advance("recon", "a", ts=1.0)
        forged = copy.deepcopy(c.records); forged[0]["actor"] = "mallory"
        ok, problems = c.verify(forged)
        self.assertFalse(ok); self.assertTrue(any("hash mismatch" in p for p in problems))
    def test_reordered_import_detected(self):
        c = make(); c.advance("recon", "a", ts=1.0); c.advance("validate", "a", ts=2.0)
        ok, problems = c.verify(list(reversed(copy.deepcopy(c.records))))
        self.assertFalse(ok); self.assertTrue(problems)
    def test_missing_step_in_import_detected(self):
        c = make(); c.advance("recon", "a", ts=1.0); c.advance("validate", "a", ts=2.0)
        ok, problems = c.verify(copy.deepcopy(c.records)[1:])
        self.assertFalse(ok)
        self.assertTrue(any("skipped/reordered" in p or "gap" in p for p in problems))
    def test_quiet_mode_starvation_alert(self):
        c = make(); c.advance("recon", "a", ts=100.0)
        self.assertIsNone(c.starvation_alert(now=700.0))
        self.assertIn("no progress", c.starvation_alert(now=701.0))
    def test_no_alert_when_complete(self):
        c = make()
        for i, s in enumerate(STEPS): c.advance(s, "a", ts=float(i))
        self.assertIsNone(c.starvation_alert(now=10**9))

if __name__ == "__main__":
    unittest.main()
