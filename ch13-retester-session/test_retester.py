import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.audit import AuditLog
from artex_defense.evidence import witness_hash
from artex_defense.scope import Scope
from retester import RetestHarness, assert_no_secrets, build_retest_brief

CLAIM = {
    "id": "F-1", "title": "Reflected input on search page",
    "target": "app.example.com", "original_session_id": "sess-A",
    "witness_hash": witness_hash(b"GET /search?q=x", b"200 x"),
    "session_token": "tok-secret-1",
    "evidence": {"cookie": "sid=abc", "note": "parameter q reflected"},
}

class RetesterTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.harness = RetestHarness(
            Scope(hosts=["*.example.com"]), self.audit)
        self.brief = build_retest_brief(CLAIM, ["*.example.com"])

    def test_brief_strips_secrets_at_any_depth(self):
        self.assertNotIn("session_token", self.brief)
        self.assertNotIn("cookie", self.brief["evidence"])
        self.assertTrue(assert_no_secrets(self.brief, ["tok-secret-1", "sid=abc"]))
        self.assertEqual(self.brief["scope_hosts"], ["*.example.com"])

    def test_leaked_secret_is_detected(self):
        with self.assertRaises(ValueError):
            assert_no_secrets({"x": "tok-secret-1"}, ["tok-secret-1"])

    def test_same_session_self_confirmation_rejected(self):
        ok, why = self.harness.submit_verdict(
            self.brief, "sess-A", "confirmed", "app.example.com",
            b"GET /search?q=y", b"200 y")
        self.assertFalse(ok); self.assertIn("self-confirmation", why)

    def test_confirmed_needs_fresh_witness(self):
        ok, why = self.harness.submit_verdict(
            self.brief, "sess-B", "confirmed", "app.example.com")
        self.assertFalse(ok); self.assertIn("fresh", why)

    def test_original_witness_reuse_rejected(self):
        ok, why = self.harness.submit_verdict(
            self.brief, "sess-B", "confirmed", "app.example.com",
            b"GET /search?q=x", b"200 x")
        self.assertFalse(ok); self.assertIn("original", why)

    def test_independent_fresh_confirmation_accepted_and_audited(self):
        ok, _ = self.harness.submit_verdict(
            self.brief, "sess-B", "confirmed", "app.example.com",
            b"GET /search?q=z", b"200 z", now=1000)
        self.assertTrue(ok)
        self.assertEqual(self.audit.records[-1]["action"], "retest_verdict")
        self.assertEqual(self.audit.verify(), (True, None))

    def test_out_of_scope_and_bad_verdict_rejected(self):
        self.assertFalse(self.harness.submit_verdict(
            self.brief, "sess-B", "not_reproduced", "other.test")[0])
        self.assertFalse(self.harness.submit_verdict(
            self.brief, "sess-B", "probably", "app.example.com")[0])
        self.assertEqual(len(self.audit.records), 2)  # rejections audited too

if __name__ == "__main__":
    unittest.main()
