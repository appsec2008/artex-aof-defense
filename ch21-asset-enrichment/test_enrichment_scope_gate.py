import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from artex_defense.audit import AuditLog
from artex_defense.evidence import witness_hash
from artex_defense.scope import Scope
from enrichment_scope_gate import EnrichmentScopeGate, detect_ungated_dns


class EnrichmentGateTests(unittest.TestCase):
    def setUp(self):
        self.resolved, self.fetched = [], []
        self.audit = AuditLog()
        self.gate = EnrichmentScopeGate(
            Scope(hosts=["*.example.com"]),
            resolver=lambda h: self.resolved.append(h) or ["203.0.113.7"],
            fetcher=lambda u: self.fetched.append(u) or
            {"status_code": 200, "title": "Example"},
            audit=self.audit)

    def test_in_scope_dns_and_http(self):
        r = self.gate.enrich_dns("api.example.com")
        self.assertEqual(r.data["answers"], ["203.0.113.7"])
        r = self.gate.enrich_http("https://api.example.com/")
        self.assertEqual(r.data["status_code"], 200)

    def test_out_of_scope_makes_no_call_at_all(self):
        self.assertIsNone(self.gate.enrich_dns("evil.test"))
        self.assertIsNone(self.gate.enrich_http("https://evil.test/"))
        self.assertEqual(self.resolved, [])   # resolver never invoked
        self.assertEqual(self.fetched, [])    # fetcher never invoked

    def test_expired_scope_denies(self):
        gate = EnrichmentScopeGate(
            Scope(hosts=["*.example.com"], expires_at=100),
            resolver=lambda h: ["203.0.113.7"])
        self.assertIsNone(gate.enrich_dns("api.example.com", now=200))

    def test_results_unverified_until_anchored(self):
        r = self.gate.enrich_http("https://api.example.com/")
        self.assertEqual(r.status, "unverified")
        self.assertFalse(r.usable_for_decision)
        self.assertFalse(self.gate.anchor(r, "not-a-hash"))
        self.assertFalse(r.usable_for_decision)
        wh = witness_hash(b"GET / HTTP/1.1", b"HTTP/1.1 200 OK")
        self.assertTrue(self.gate.anchor(r, wh))
        self.assertEqual(r.status, "anchored")
        self.assertTrue(r.usable_for_decision)

    def test_ungated_dns_detection(self):
        scope = Scope(hosts=["*.example.com"])
        calls = [
            {"host": "api.example.com", "gated": True},     # fine
            {"host": "api.example.com", "gated": False},    # bypassed gate
            {"host": "evil.test", "gated": True},           # gated but out
            {"host": "evil.test", "gated": False},          # both
        ]
        violations = detect_ungated_dns(calls, scope)
        self.assertEqual(len(violations), 3)
        self.assertIn("ungated", violations[0]["violation"])
        self.assertIn("out of scope", violations[1]["violation"])

    def test_gated_calls_logged_for_audit(self):
        self.gate.enrich_dns("api.example.com")
        self.gate.enrich_dns("evil.test")
        self.assertEqual(self.gate.dns_calls,
                         [{"host": "api.example.com", "gated": True}])
        self.assertEqual(
            detect_ungated_dns(self.gate.dns_calls,
                               Scope(hosts=["*.example.com"])), [])
        self.assertEqual(self.audit.verify(), (True, None))


if __name__ == "__main__":
    unittest.main()
