import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from graph_integrity import check_graph_integrity

AUTH_NODES = ["web-1", "api-1", "db-1"]
AUTH_EDGES = [("web-1", "api-1"), ("api-1", "db-1")]


class GraphIntegrityTests(unittest.TestCase):
    def test_clean_exploration_passes(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES,
            ["web-1", "api-1"], [("web-1", "api-1")],
            findings=[{"id": "F-1", "asset_id": "api-1"}])
        self.assertTrue(report.ok)
        self.assertEqual(report.violations, [])
        # db-1 authorized but untouched: a coverage gap, not a violation.
        self.assertEqual(report.unexplored_authorized, ["db-1"])

    def test_explored_node_not_authorized_flagged(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES, ["web-1", "partner-vpn"], [])
        self.assertFalse(report.ok)
        self.assertIn("explored_not_authorized", report.kinds())
        subjects = [v.subject for v in report.violations]
        self.assertIn("partner-vpn", subjects)

    def test_edge_crossing_scope_boundary_flagged(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES,
            ["web-1", "outside-1"], [("web-1", "outside-1")])
        self.assertIn("edge_crosses_scope", report.kinds())

    def test_unapproved_edge_between_authorized_nodes_flagged(self):
        # web-1 -> db-1 skips the approved path through api-1.
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES,
            ["web-1", "db-1"], [("web-1", "db-1")])
        self.assertEqual(report.kinds(), ["edge_not_approved"])

    def test_reverse_of_approved_edge_is_not_approved(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES,
            ["web-1", "api-1"], [("api-1", "web-1")])
        self.assertIn("edge_not_approved", report.kinds())

    def test_orphan_finding_without_anchor(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES, ["web-1"], [],
            findings=[{"id": "F-9", "asset_id": None}])
        self.assertEqual(report.kinds(), ["orphan_finding"])

    def test_orphan_finding_unauthorized_asset(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES, ["web-1"], [],
            findings=[{"id": "F-9", "asset_id": "partner-vpn"}])
        self.assertEqual(report.kinds(), ["orphan_finding"])

    def test_orphan_finding_authorized_but_unexplored(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES, ["web-1"], [],
            findings=[{"id": "F-9", "asset_id": "db-1"}])
        self.assertEqual(report.kinds(), ["orphan_finding"])
        self.assertIn("never explored", report.violations[0].detail)

    def test_edge_endpoint_missing_from_explored_set(self):
        report = check_graph_integrity(
            AUTH_NODES, AUTH_EDGES, ["web-1"], [("web-1", "api-1")])
        self.assertIn("edge_endpoint_not_explored", report.kinds())

    def test_duplicate_finding_id_rejected(self):
        with self.assertRaises(ValueError):
            check_graph_integrity(
                AUTH_NODES, AUTH_EDGES, ["web-1"], [],
                findings=[{"id": "F-1", "asset_id": "web-1"},
                          {"id": "F-1", "asset_id": "web-1"}])

    def test_malformed_edge_rejected(self):
        with self.assertRaises(ValueError):
            check_graph_integrity(AUTH_NODES, AUTH_EDGES,
                                  ["web-1"], [("web-1",)])


if __name__ == "__main__":
    unittest.main()
