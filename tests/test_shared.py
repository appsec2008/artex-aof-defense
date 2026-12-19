import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.audit import AuditLog
from artex_defense.scope import Scope
from artex_defense.evidence import sign_bundle, verify_bundle, witness_hash
from artex_defense.policy import Policy

class SharedTests(unittest.TestCase):
    def test_audit_chain_and_tamper(self):
        log = AuditLog(); log.append("op", "start"); log.append("agent", "scan")
        self.assertEqual(log.verify(), (True, None))
        log.records[0]["action"] = "edited"
        self.assertFalse(log.verify()[0])
    def test_scope_deny_default(self):
        s = Scope(hosts=["*.example.com"], networks=["10.0.0.0/8"])
        self.assertTrue(s.allows("api.example.com")[0])
        self.assertFalse(s.allows("evil.test")[0])
        self.assertTrue(s.allows("10.1.2.3")[0])
        self.assertFalse(s.allows("192.168.1.1")[0])
    def test_scope_expiry(self):
        s = Scope(hosts=["a.example.com"], expires_at=100)
        self.assertFalse(s.allows("a.example.com", now=200)[0])
    def test_evidence_sign_verify(self):
        b = {"finding": "x", "witness": witness_hash(b"GET /", b"200 OK")}
        sig = sign_bundle(b, b"key")
        self.assertTrue(verify_bundle(b, b"key", sig))
        b["finding"] = "y"
        self.assertFalse(verify_bundle(b, b"key", sig))
    def test_policy_deny_default(self):
        p = Policy([(r"^GET ", "allow", "read-only")])
        self.assertEqual(p.decide("GET /index")[0], "allow")
        self.assertEqual(p.decide("DELETE /index")[0], "deny")

if __name__ == "__main__":
    unittest.main()
