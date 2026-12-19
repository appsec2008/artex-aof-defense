import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from artex_defense.audit import AuditLog
from trace_memory_guard import TraceMemoryGuard, escape_like, redact


class TraceMemoryTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.mem = TraceMemoryGuard(audit=self.audit)
        self.mem.store("worker-a", "found login form at /admin")
        self.mem.store("worker-b", "found login form at /internal")

    def test_namespace_isolation_on_search(self):
        hits = self.mem.search("worker-a", "login form")
        self.assertEqual([h["worker"] for h in hits], ["worker-a"])

    def test_namespace_isolation_on_get(self):
        b_id = self.mem.search("worker-b", "internal")[0]["id"]
        self.assertIsNone(self.mem.get("worker-a", b_id))

    def test_publish_shares_explicitly(self):
        a_id = self.mem.search("worker-a", "admin")[0]["id"]
        self.assertFalse(self.mem.publish("worker-b", a_id))  # not owner
        self.assertTrue(self.mem.publish("worker-a", a_id))
        hits = self.mem.search("worker-b", "admin")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["namespace"], "shared")

    def test_sql_injection_is_literal_text(self):
        self.assertEqual(self.mem.search("worker-a", "' OR 1=1 --"), [])
        self.assertEqual(
            self.mem.search("worker-a", "'; DROP TABLE traces; --"), [])
        self.assertEqual(len(self.mem.search("worker-a", "login")), 1)

    def test_like_wildcards_match_literally(self):
        self.mem.store("worker-a", "coverage 100% of routes")
        self.mem.store("worker-a", "coverage 1000 routes")
        hits = self.mem.search("worker-a", "100%")
        self.assertEqual(len(hits), 1)
        self.assertIn("100%", hits[0]["summary"])
        self.assertEqual(self.mem.search("worker-a", "%"),
                         [h for h in hits])  # only literal-% trace
        self.mem.store("worker-a", "file_name noted")
        self.mem.store("worker-a", "fileXname noted")
        hits = self.mem.search("worker-a", "file_name")
        self.assertEqual(len(hits), 1)

    def test_escape_like(self):
        self.assertEqual(escape_like(r"a%b_c\d"), r"a\%b\_c\\d")

    def test_redaction_before_storage(self):
        secret = "sk-live-1234567890abcdef"
        self.mem.store("worker-a",
                       f"Authorization: Bearer abc.def.ghi key={secret} "
                       "password=hunter2 AKIAIOSFODNN7EXAMPLE")
        stored = "\n".join(self.mem.raw_summaries())
        for leaked in (secret, "hunter2", "abc.def.ghi",
                       "AKIAIOSFODNN7EXAMPLE"):
            self.assertNotIn(leaked, stored)
        self.assertIn("[REDACTED]", stored)

    def test_redact_keeps_ordinary_text(self):
        text = "token endpoint returned 200 for /oauth/token"
        self.assertEqual(redact(text), text)

    def test_audit_chain_intact(self):
        self.mem.publish("worker-a",
                         self.mem.search("worker-a", "admin")[0]["id"])
        self.assertEqual(self.audit.verify(), (True, None))


if __name__ == "__main__":
    unittest.main()
