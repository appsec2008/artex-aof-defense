import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from artex_defense.audit import AuditLog
from artex_defense.scope import Scope
from scope_gate import ScopeGate

NOW = 1_700_000_000  # fixed clock: deterministic, non-zero


def make_gate(expires_at=None, allowed_tools=None):
    scope = Scope(hosts=["*.example.com", "example.com"],
                  networks=["10.0.0.0/8"], expires_at=expires_at)
    audit = AuditLog()
    return ScopeGate(scope, audit, allowed_tools=allowed_tools), audit


class ScopeGateTests(unittest.TestCase):
    def test_in_scope_target_dispatched(self):
        gate, audit = make_gate()
        calls = []
        decision = gate.dispatch("fetch", "https://api.example.com/items",
                                 lambda t: calls.append(t) or "ok", now=NOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.result, "ok")
        self.assertEqual(calls, ["https://api.example.com/items"])
        self.assertEqual(audit.records[-1]["action"], "allow")

    def test_out_of_scope_target_denied_handler_never_called(self):
        gate, audit = make_gate()
        calls = []
        decision = gate.dispatch("fetch", "https://evil.test/",
                                 lambda t: calls.append(t), now=NOW)
        self.assertFalse(decision.allowed)
        self.assertEqual(calls, [])
        self.assertEqual(audit.records[-1]["action"], "deny")

    def test_lookalike_host_denied(self):
        gate, _ = make_gate()
        for target in ("https://example.com.evil.test/",
                       "https://notexample.com/",
                       "https://api.example.com@evil.test/"):
            decision = gate.dispatch("fetch", target, lambda t: "ran",
                                     now=NOW)
            self.assertFalse(decision.allowed, target)

    def test_expired_scope_denies_everything(self):
        gate, _ = make_gate(expires_at=NOW - 1)
        decision = gate.dispatch("fetch", "https://api.example.com/",
                                 lambda t: "ran", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("expired", decision.reason)

    def test_bare_host_and_ip_targets(self):
        gate, _ = make_gate()
        self.assertTrue(gate.dispatch(
            "probe", "api.example.com:8443", lambda t: 1, now=NOW).allowed)
        self.assertTrue(gate.dispatch(
            "probe", "10.1.2.3", lambda t: 1, now=NOW).allowed)
        self.assertFalse(gate.dispatch(
            "probe", "192.168.1.1", lambda t: 1, now=NOW).allowed)

    def test_tool_allow_list(self):
        gate, _ = make_gate(allowed_tools=["fetch"])
        decision = gate.dispatch("shell", "https://api.example.com/",
                                 lambda t: "ran", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("allow-list", decision.reason)

    def test_redirect_to_out_of_scope_host_never_fetched(self):
        gate, audit = make_gate()
        fetched = []

        def fetch(url):
            fetched.append(url)
            if "api.example.com" in url:
                return 302, "https://evil.test/steal", None
            return 200, None, "secret"

        decision = gate.dispatch_with_redirects(
            "fetch", "https://api.example.com/start", fetch, now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("redirect", decision.reason)
        # The out-of-scope host was denied before any contact.
        self.assertEqual(fetched, ["https://api.example.com/start"])

    def test_in_scope_redirect_chain_followed(self):
        gate, _ = make_gate()
        pages = {"https://api.example.com/a":
                     (302, "https://www.example.com/b", None),
                 "https://www.example.com/b": (200, None, "done")}
        decision = gate.dispatch_with_redirects(
            "fetch", "https://api.example.com/a",
            lambda url: pages[url], now=NOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.result, (200, "done"))

    def test_redirect_loop_cut_off(self):
        gate, _ = make_gate()
        decision = gate.dispatch_with_redirects(
            "fetch", "https://api.example.com/loop",
            lambda url: (302, "https://api.example.com/loop", None),
            now=NOW, max_redirects=3)
        self.assertFalse(decision.allowed)
        self.assertIn("redirect limit", decision.reason)

    def test_every_decision_audited_and_chain_verifies(self):
        gate, audit = make_gate()
        gate.dispatch("fetch", "https://api.example.com/", lambda t: 1,
                      now=NOW)
        gate.dispatch("fetch", "https://evil.test/", lambda t: 1, now=NOW)
        gate.dispatch("fetch", "not a url ::", lambda t: 1, now=NOW)
        self.assertEqual([r["action"] for r in audit.records],
                         ["allow", "deny", "deny"])
        self.assertEqual(audit.verify(), (True, None))
        # Audit detail holds host + reason, never a full URL/query.
        for record in audit.records:
            self.assertNotIn("://", str(record["detail"]))


if __name__ == "__main__":
    unittest.main()
