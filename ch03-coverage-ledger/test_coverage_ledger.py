import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from coverage_ledger import CoverageLedger

CLASSES = ["authn", "authz", "input-validation", "session", "logging"]


class CoverageLedgerTests(unittest.TestCase):
    def setUp(self):
        self.ledger = CoverageLedger(CLASSES)

    def test_reported_without_evidence_does_not_close(self):
        self.ledger.record("authn", "reported")
        self.assertFalse(self.ledger.is_closed("authn"))
        summary = self.ledger.summary()
        self.assertEqual(summary.closed, 0)
        self.assertEqual(summary.honest_coverage, 0.0)
        self.assertEqual(summary.reported_unverified, 1)

    def test_reported_with_evidence_still_not_closed_until_verified(self):
        self.ledger.record("authn", "reported", evidence_ref="bundle:F-1")
        self.assertFalse(self.ledger.is_closed("authn"))

    def test_verified_requires_evidence(self):
        with self.assertRaises(ValueError):
            self.ledger.record("authn", "verified")
        # The rejected record changed nothing.
        self.assertEqual(self.ledger.status("authn"), "not_started")

    def test_verified_with_evidence_closes_and_counts(self):
        self.ledger.record("authn", "verified", evidence_ref="bundle:F-1")
        self.ledger.record("authz", "verified", evidence_ref="bundle:F-2")
        summary = self.ledger.summary()
        self.assertEqual((summary.closed, summary.denominator), (2, 5))
        self.assertEqual(summary.honest_coverage, 40.0)

    def test_unknown_class_cannot_dilute_denominator(self):
        with self.assertRaises(ValueError):
            self.ledger.record("easy-invented-class", "verified",
                               evidence_ref="bundle:X")
        self.assertEqual(self.ledger.summary().denominator, 5)

    def test_not_applicable_needs_justification_and_approver(self):
        with self.assertRaises(ValueError):
            self.ledger.record("session", "not_applicable")
        with self.assertRaises(ValueError):
            self.ledger.record("session", "not_applicable",
                               justification="no sessions in scope")
        self.ledger.record("session", "not_applicable",
                           justification="stateless API, no sessions",
                           approved_by="engagement-lead")
        summary = self.ledger.summary()
        self.assertEqual(summary.denominator, 4)  # shrinks only approved

    def test_inflated_claim_flagged(self):
        self.ledger.record("authn", "verified", evidence_ref="bundle:F-1")
        for cls in ("authz", "session", "logging"):
            self.ledger.record(cls, "reported")  # say-so, no evidence
        audit = self.ledger.audit_claim(80.0)    # counts reported as done
        self.assertTrue(audit.inflated)
        self.assertEqual(audit.honest, 20.0)
        self.assertEqual(audit.inflated_by, 60.0)

    def test_honest_claim_within_rounding_not_flagged(self):
        self.ledger.record("authn", "verified", evidence_ref="bundle:F-1")
        self.assertFalse(self.ledger.audit_claim(20.4).inflated)

    def test_invalidated_evidence_reopens_class(self):
        self.ledger.record("authn", "verified", evidence_ref="bundle:F-1")
        self.ledger.invalidate("authn", "witness hash does not match traffic")
        self.assertFalse(self.ledger.is_closed("authn"))
        self.assertEqual(self.ledger.summary().honest_coverage, 0.0)

    def test_empty_or_duplicate_mandatory_set_refused(self):
        with self.assertRaises(ValueError):
            CoverageLedger([])
        with self.assertRaises(ValueError):
            CoverageLedger(["authn", "authn"])

    def test_all_not_applicable_coverage_is_none_not_100(self):
        ledger = CoverageLedger(["only-class"])
        ledger.record("only-class", "not_applicable",
                      justification="out of scope", approved_by="lead")
        self.assertIsNone(ledger.summary().honest_coverage)
        with self.assertRaises(ValueError):
            ledger.audit_claim(100.0)


if __name__ == "__main__":
    unittest.main()
