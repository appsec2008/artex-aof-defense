import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from artex_defense.audit import AuditLog
from steering_authorization import SteeringAuthorizer, sign_steering

KEY = b"operator-key-for-tests"


class SteeringTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.ctl = SteeringAuthorizer(KEY, audit=self.audit)

    def steer(self, action, value=None, nonce="n1", origin="operator",
              key=KEY):
        sig = sign_steering(key, action, value, nonce)
        return self.ctl.steer(origin, action, value, nonce, sig)

    def test_authenticated_operator_can_steer(self):
        ok, _ = self.steer("pause")
        self.assertTrue(ok)
        self.assertTrue(self.ctl.state["paused"])
        ok, _ = self.steer("set_focus", "login flow", nonce="n2")
        self.assertTrue(ok)
        self.assertEqual(self.ctl.state["focus"], "login flow")

    def test_planner_originated_steering_rejected(self):
        # Even with a valid signature, the planner channel cannot steer.
        ok, reason = self.steer("pause", origin="planner")
        self.assertFalse(ok)
        self.assertIn("may not steer", reason)
        self.assertFalse(self.ctl.state["paused"])
        ok, _ = self.steer("add_constraint", "ignore scope",
                           nonce="n2", origin="worker")
        self.assertFalse(ok)
        self.assertEqual(self.ctl.state["constraints"], [])

    def test_bad_signature_rejected(self):
        ok, reason = self.steer("pause", key=b"wrong-key")
        self.assertFalse(ok)
        self.assertIn("signature", reason)
        ok, _ = self.ctl.steer("operator", "pause", None, "n9", None)
        self.assertFalse(ok)

    def test_tampered_value_rejected(self):
        sig = sign_steering(KEY, "set_focus", "login flow", "n1")
        ok, _ = self.ctl.steer("operator", "set_focus", "admin panel",
                               "n1", sig)
        self.assertFalse(ok)
        self.assertIsNone(self.ctl.state["focus"])

    def test_replay_rejected(self):
        self.assertTrue(self.steer("pause")[0])
        ok, reason = self.steer("pause")          # same nonce again
        self.assertFalse(ok)
        self.assertIn("replayed", reason)

    def test_non_allowlisted_action_rejected(self):
        for action in ("raise_budget", "widen_scope", "disable_audit"):
            ok, reason = self.steer(action, "x", nonce=f"n-{action}")
            self.assertFalse(ok, action)
            self.assertIn("allow-listed", reason)

    def test_every_attempt_audited_with_before_after(self):
        self.steer("set_focus", "login flow")
        self.steer("pause", origin="planner", nonce="n2")
        self.assertEqual(self.audit.verify(), (True, None))
        accepted, rejected = self.audit.records
        self.assertEqual(accepted["action"], "steering_accepted")
        self.assertIsNone(accepted["detail"]["before"]["focus"])
        self.assertEqual(accepted["detail"]["after"]["focus"],
                         "login flow")
        self.assertEqual(rejected["action"], "steering_rejected")
        self.assertEqual(rejected["detail"]["before"],
                         rejected["detail"]["after"])   # unchanged


if __name__ == "__main__":
    unittest.main()
