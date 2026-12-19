import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from anchor_validator import AnchorValidator, Finding, make_witness

KEY = b"test-signing-key"
W1 = make_witness(b"GET /admin HTTP/1.1", b"HTTP/1.1 200 OK")
W2 = make_witness(b"GET /login HTTP/1.1", b"HTTP/1.1 200 OK")


def finding(fid="F-1", asset="web-1", witness=W1, title="Admin page exposed",
            severity="high"):
    return Finding(fid, asset, witness, title, severity)


class AnchorValidatorTests(unittest.TestCase):
    def setUp(self):
        self.validator = AnchorValidator(["web-1", "api-1"], KEY)

    def test_valid_finding_accepted(self):
        accepted, rejected = self.validator.validate([finding()])
        self.assertEqual(len(accepted), 1)
        self.assertEqual(rejected, [])

    def test_unanchored_no_asset_rejected(self):
        _, rejected = self.validator.validate([finding(asset="")])
        self.assertIn("unanchored", rejected[0].reason)

    def test_unknown_asset_rejected(self):
        _, rejected = self.validator.validate([finding(asset="partner-1")])
        self.assertIn("not a known asset", rejected[0].reason)

    def test_missing_or_malformed_witness_rejected(self):
        for bad in ("", "not-a-hash", W1.upper(), W1[:63]):
            _, rejected = self.validator.validate([finding(witness=bad)])
            self.assertEqual(len(rejected), 1, bad)
            self.assertIn("witness", rejected[0].reason)

    def test_duplicate_anchor_rejected_first_wins(self):
        accepted, rejected = self.validator.validate(
            [finding("F-1"), finding("F-2", title="Same observation again")])
        self.assertEqual([f.finding_id for f in accepted], ["F-1"])
        self.assertEqual(rejected[0].finding_id, "F-2")
        self.assertIn("duplicate anchor", rejected[0].reason)

    def test_same_witness_on_different_asset_is_not_duplicate(self):
        accepted, rejected = self.validator.validate(
            [finding("F-1", asset="web-1"), finding("F-2", asset="api-1")])
        self.assertEqual(len(accepted), 2)
        self.assertEqual(rejected, [])

    def test_duplicate_finding_id_rejected(self):
        _, rejected = self.validator.validate(
            [finding("F-1"), finding("F-1", witness=W2)])
        self.assertIn("duplicate finding_id", rejected[0].reason)

    def test_signed_bundle_round_trip(self):
        bundle = self.validator.export_signed_bundle(
            [finding("F-2", witness=W2), finding("F-1")])
        # Deterministic order regardless of input order.
        self.assertEqual([f["finding_id"] for f in bundle["findings"]],
                         ["F-1", "F-2"])
        self.assertTrue(self.validator.verify_export(bundle))

    def test_tampered_bundle_fails_verification(self):
        bundle = self.validator.export_signed_bundle([finding()])
        bundle["findings"][0]["severity"] = "info"
        self.assertFalse(self.validator.verify_export(bundle))

    def test_wrong_key_fails_verification(self):
        bundle = self.validator.export_signed_bundle([finding()])
        other = AnchorValidator(["web-1", "api-1"], b"other-key")
        self.assertFalse(other.verify_export(bundle))

    def test_export_is_fail_closed(self):
        with self.assertRaises(ValueError):
            self.validator.export_signed_bundle(
                [finding("F-1"), finding("F-2", asset="")])

    def test_empty_key_refused(self):
        with self.assertRaises(ValueError):
            AnchorValidator(["web-1"], b"")


if __name__ == "__main__":
    unittest.main()
