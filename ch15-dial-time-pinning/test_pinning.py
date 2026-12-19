import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.audit import AuditLog
from artex_defense.scope import Scope
from pinning import PinningChecker

def sequence_resolver(*answers):
    """Resolver returning each answer in turn, then repeating the last."""
    state = {"i": 0}
    def resolve(host):
        answer = answers[min(state["i"], len(answers) - 1)]
        state["i"] += 1
        return answer
    return resolve

class PinningTests(unittest.TestCase):
    def test_pin_and_verify_stable_resolution(self):
        c = PinningChecker(lambda h: ["93.184.216.34"])
        self.assertTrue(c.pin("App.Example.com.")[0])
        self.assertEqual(c.pinned_ips("app.example.com"), ("93.184.216.34",))
        self.assertTrue(c.verify("app.example.com",
                                 sni="app.example.com",
                                 host_header="app.example.com:443")[0])

    def test_rebinding_second_resolution_differs(self):
        c = PinningChecker(sequence_resolver(["93.184.216.34"], ["93.184.216.35"]))
        self.assertTrue(c.pin("app.example.com")[0])
        ok, why = c.verify("app.example.com")
        self.assertFalse(ok); self.assertIn("rebinding", why)

    def test_private_ip_from_public_name_blocked(self):
        for ip in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "::1"):
            c = PinningChecker(lambda h, ip=ip: [ip])
            ok, why = c.pin("app.example.com")
            self.assertFalse(ok, ip); self.assertIn("non-public", why)

    def test_allow_private_is_explicit_opt_in(self):
        c = PinningChecker(lambda h: ["10.0.0.5"], allow_private=True)
        self.assertTrue(c.pin("internal.example.com")[0])

    def test_sni_and_host_mismatch_blocked(self):
        c = PinningChecker(lambda h: ["93.184.216.34"])
        c.pin("app.example.com")
        self.assertFalse(c.verify("app.example.com", sni="other.example.com")[0])
        self.assertFalse(c.verify("app.example.com",
                                  host_header="other.example.com")[0])

    def test_unpinned_and_out_of_scope_blocked(self):
        c = PinningChecker(lambda h: ["93.184.216.34"],
                           scope=Scope(hosts=["*.example.com"]))
        self.assertFalse(c.verify("app.example.com")[0])
        self.assertFalse(c.pin("evil.test")[0])

    def test_redirect_to_private_blocked_public_allowed(self):
        audit = AuditLog()
        answers = {"cdn.example.com": ["93.184.216.34"],
                   "sneaky.example.com": ["169.254.169.254"]}
        c = PinningChecker(lambda h: answers[h], audit=audit)
        self.assertFalse(c.check_redirect(
            "app.example.com", "http://169.254.169.254/latest/meta-data/")[0])
        self.assertFalse(c.check_redirect(
            "app.example.com", "https://sneaky.example.com/")[0])
        self.assertTrue(c.check_redirect(
            "app.example.com", "https://cdn.example.com/asset")[0])
        self.assertEqual(len(audit.records), 3)

if __name__ == "__main__":
    unittest.main()
