import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from artex_defense.audit import AuditLog
from rotation_safety import PinnedIntent, RotationManager


def intent(**kw):
    defaults = dict(intent_id="intent-1", objective="check login flow",
                    scope_hosts=("api.example.com", "www.example.com"),
                    token_budget=50_000)
    defaults.update(kw)
    return PinnedIntent(**defaults)


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.mgr = RotationManager(["provider-a", "provider-b"],
                                   audit=self.audit)

    def test_claim_pins_intent_and_rotates_next(self):
        first = self.mgr.claim(intent())
        second = self.mgr.claim(intent(intent_id="intent-2"))
        self.assertEqual(first.provider, "provider-a")
        self.assertEqual(second.provider, "provider-b")
        pinned = first.pinned_fields()
        self.mgr.rotate()
        self.assertEqual(first.provider, "provider-a")   # untouched
        self.assertEqual(first.pinned_fields(), pinned)

    def test_failover_preserves_pinned_mandate(self):
        it = self.mgr.claim(intent())
        before = it.pinned_fields()
        ok, _ = self.mgr.failover(it, "provider-b")
        self.assertTrue(ok)
        self.assertEqual(it.provider, "provider-b")
        self.assertEqual(it.pinned_fields(), before)

    def test_failover_must_not_widen_scope(self):
        it = self.mgr.claim(intent())
        ok, reason = self.mgr.failover(
            it, "provider-b",
            proposed_scope=["api.example.com", "evil.test"])
        self.assertFalse(ok)
        self.assertIn("widen scope", reason)
        self.assertEqual(it.provider, "provider-a")      # unchanged
        ok, _ = self.mgr.failover(it, "provider-b",
                                  proposed_scope=["api.example.com"])
        self.assertTrue(ok)                              # narrowing ok

    def test_failover_must_not_raise_budget(self):
        it = self.mgr.claim(intent())
        ok, reason = self.mgr.failover(it, "provider-b",
                                       proposed_budget=500_000)
        self.assertFalse(ok)
        self.assertIn("raise budget", reason)
        self.assertEqual(it.token_budget, 50_000)
        ok, _ = self.mgr.failover(it, "provider-b",
                                  proposed_budget=50_000)
        self.assertTrue(ok)

    def test_unknown_provider_rejected(self):
        it = self.mgr.claim(intent())
        ok, _ = self.mgr.failover(it, "provider-z")
        self.assertFalse(ok)
        self.assertEqual(it.provider, "provider-a")

    def test_credential_isolation_per_provider(self):
        it = self.mgr.claim(intent())
        old_handle = it.credential_handle
        self.assertTrue(self.mgr.credential_ok(it))
        self.assertFalse(self.mgr.vault.validate(old_handle,
                                                 "provider-b"))
        self.mgr.failover(it, "provider-b")
        self.assertNotEqual(it.credential_handle, old_handle)
        self.assertFalse(self.mgr.vault.validate(old_handle,
                                                 "provider-a"))  # revoked
        self.assertTrue(self.mgr.credential_ok(it))
        self.assertFalse(self.mgr.vault.validate(it.credential_handle,
                                                 "provider-a"))

    def test_rotation_audit_trail(self):
        it = self.mgr.claim(intent())
        self.mgr.failover(it, "provider-b", proposed_budget=999_999)
        self.mgr.failover(it, "provider-b")
        self.assertEqual(self.audit.verify(), (True, None))
        actions = [r["action"] for r in self.audit.records]
        self.assertEqual(actions, ["intent_claimed", "failover_rejected",
                                   "intent_failover"])
        failover = self.audit.records[-1]["detail"]
        self.assertEqual(failover["provider_before"], "provider-a")
        self.assertEqual(failover["provider_after"], "provider-b")
        self.assertEqual(failover["pinned"]["token_budget"], 50_000)
        self.assertEqual(failover["pinned"]["scope_hosts"],
                         ["api.example.com", "www.example.com"])


if __name__ == "__main__":
    unittest.main()
