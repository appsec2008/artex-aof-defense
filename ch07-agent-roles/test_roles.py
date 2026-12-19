import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from roles import RoleMatrix
from artex_defense.audit import AuditLog

class TestRoles(unittest.TestCase):
    def setUp(self): self.m = RoleMatrix()
    def test_planner_cannot_execute(self):
        self.assertFalse(self.m.check("planner", "execute_tool").allowed)
    def test_planner_can_plan(self):
        self.assertTrue(self.m.check("planner", "plan").allowed)
    def test_executor_cannot_approve(self):
        self.assertFalse(self.m.check("executor", "approve",
                                      actor_id="e1", work_owner_id="e2").allowed)
    def test_reviewer_cannot_approve_own_work(self):
        d = self.m.check("reviewer", "approve", actor_id="r1", work_owner_id="r1")
        self.assertFalse(d.allowed); self.assertIn("own work", d.reason)
    def test_reviewer_can_approve_others_work(self):
        self.assertTrue(self.m.check("reviewer", "approve",
                                     actor_id="r1", work_owner_id="e1").allowed)
    def test_unknown_role_fails_closed(self):
        self.assertFalse(self.m.check("superuser", "plan").allowed)
    def test_unknown_tool_fails_closed(self):
        self.assertFalse(self.m.check("reviewer", "shell").allowed)
    def test_require_raises_and_audit_logs(self):
        audit = AuditLog(); m = RoleMatrix(audit=audit)
        with self.assertRaises(PermissionError):
            m.require("auditor", "execute_tool")
        self.assertEqual(audit.verify(), (True, None))
        self.assertFalse(audit.records[0]["detail"]["allowed"])

if __name__ == "__main__":
    unittest.main()
