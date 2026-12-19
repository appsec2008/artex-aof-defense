import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.audit import AuditLog
from artex_defense.scope import Scope
from replay_guard import ReplayGuard, looks_like_production, sanitize

class ReplayGuardTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.guard = ReplayGuard(
            Scope(hosts=["*.example.com"]), self.audit, "op-token-123")

    def test_sanitize_strips_credentials(self):
        req = sanitize("get",
                       "https://user:pass@app.example.com/a?token=t1&q=ok",
                       {"Authorization": "Bearer x", "Cookie": "sid=1",
                        "Accept": "text/html"})
        self.assertEqual(req["url"], "https://app.example.com/a?q=ok")
        self.assertEqual(req["headers"], {"Accept": "text/html"})
        self.assertEqual(req["method"], "GET")

    def test_production_heuristic(self):
        self.assertTrue(looks_like_production("api-prod.example.com"))
        self.assertTrue(looks_like_production("production.example.com"))
        self.assertFalse(looks_like_production("staging.example.com"))
        self.assertFalse(looks_like_production("product.example.com"))

    def test_happy_path_returns_sanitized_and_audits(self):
        ok, _, req = self.guard.prepare(
            "POST", "https://app.example.com/login",
            {"Cookie": "sid=1"}, body="a=b", approval_token="op-token-123")
        self.assertTrue(ok); self.assertEqual(req["headers"], {})
        self.assertTrue(self.audit.records[-1]["detail"]["allowed"])

    def test_out_of_scope_blocked(self):
        ok, why, req = self.guard.prepare(
            "GET", "https://evil.test/", approval_token="op-token-123")
        self.assertFalse(ok); self.assertIsNone(req)
        self.assertIn("out of scope", why)

    def test_production_needs_explicit_flag(self):
        ok, why, _ = self.guard.prepare(
            "GET", "https://api-prod.example.com/", approval_token="op-token-123")
        self.assertFalse(ok); self.assertIn("allow_production", why)
        ok, _, _ = self.guard.prepare(
            "GET", "https://api-prod.example.com/",
            approval_token="op-token-123", allow_production=True)
        self.assertTrue(ok)

    def test_approval_token_required_and_every_attempt_audited(self):
        self.assertFalse(self.guard.prepare(
            "GET", "https://app.example.com/")[0])
        self.assertFalse(self.guard.prepare(
            "GET", "https://app.example.com/", approval_token="wrong")[0])
        self.assertEqual(len(self.audit.records), 2)
        self.assertEqual(self.audit.verify(), (True, None))

if __name__ == "__main__":
    unittest.main()
