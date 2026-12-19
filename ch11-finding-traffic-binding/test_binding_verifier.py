import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from binding_verifier import BindingVerifier
from artex_defense.evidence import witness_hash

PAIRS = [(b"GET /a", b"200 OK"), (b"GET /b", b"403 Forbidden")]
HASHES = [witness_hash(r, s) for r, s in PAIRS]
KEY = b"test-signing-key"

class TestBinding(unittest.TestCase):
    def setUp(self):
        self.v = BindingVerifier()
        self.v.save("F-1", 1, "verified", HASHES, title="Example finding")
    def test_binding_matches_traffic(self):
        self.assertTrue(self.v.verify_binding("F-1", PAIRS))
    def test_binding_rejects_other_traffic(self):
        self.assertFalse(self.v.verify_binding("F-1", [(b"GET /a", b"200 OK")]))
        self.assertFalse(self.v.verify_binding(
            "F-1", [(b"GET /a", b"200 OK"), (b"GET /b", b"200 OK")]))
    def test_downgrade_resave_rejected(self):
        with self.assertRaises(ValueError):
            self.v.save("F-1", 2, "claimed", HASHES)
        self.assertEqual(self.v.findings["F-1"]["strength"], "verified")
    def test_equal_strength_new_version_allowed(self):
        self.v.save("F-1", 2, "verified", HASHES)
        self.assertEqual(self.v.findings["F-1"]["version"], 2)
    def test_version_must_increase(self):
        with self.assertRaises(ValueError):
            self.v.save("F-1", 1, "verified", HASHES)
    def test_unbound_finding_rejected(self):
        with self.assertRaises(ValueError):
            self.v.save("F-2", 1, "draft", [])
    def test_signed_export_round_trip_and_tamper(self):
        exported = self.v.export_bundle("F-1", KEY)
        self.assertTrue(BindingVerifier.verify_export(exported, KEY))
        exported["bundle"]["finding"]["title"] = "edited"
        self.assertFalse(BindingVerifier.verify_export(exported, KEY))
    def test_export_refuses_credential(self):
        self.v.save("F-3", 1, "claimed", HASHES,
                    title="leak Authorization: Bearer live-secret")
        with self.assertRaises(ValueError):
            self.v.export_bundle("F-3", KEY)

if __name__ == "__main__":
    unittest.main()
