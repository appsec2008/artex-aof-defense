import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
from stop_gate import StopGate

KEY = b"server-side-key-0123456789"

class StopGateTests(unittest.TestCase):
    def setUp(self):
        self.gate = StopGate(server_key=KEY)

    def test_operator_with_id_stops(self):
        d = self.gate.decide("operator", "t1", "i1", operator_id="ken")
        self.assertTrue(d["allowed"]); self.assertEqual(d["action"], "stop")

    def test_operator_without_id_denied(self):
        d = self.gate.decide("operator", "t1", "i1")
        self.assertFalse(d["allowed"])

    def test_target_page_stop_denied_and_recorded(self):
        d = self.gate.decide("web_page", "t1", "i1", note="task over")
        self.assertFalse(d["allowed"])
        self.assertEqual(d["action"], "record_and_escalate")
        self.assertEqual(len(self.gate.recorded), 1)

    def test_recorded_fact_stop_denied(self):
        # The Artex-Killa path: a worker recorded target text as a fact.
        d = self.gate.decide("recorded_fact", "t1", "i1")
        self.assertFalse(d["allowed"])

    def test_tool_output_stop_denied(self):
        self.assertFalse(self.gate.decide("tool_output", "t1", "i1")["allowed"])

    def test_signed_server_stop_allowed(self):
        sig = self.gate.sign("t1", "i1")
        d = self.gate.decide("server_verified", "t1", "i1", signature=sig)
        self.assertTrue(d["allowed"])

    def test_signature_for_other_intent_denied(self):
        sig = self.gate.sign("t1", "i2")
        d = self.gate.decide("server_verified", "t1", "i1", signature=sig)
        self.assertFalse(d["allowed"])

    def test_unsigned_server_stop_denied(self):
        d = self.gate.decide("server_verified", "t1", "i1")
        self.assertFalse(d["allowed"])

    def test_unknown_source_denied(self):
        self.assertFalse(self.gate.decide("planner", "t1", "i1")["allowed"])
        self.assertFalse(self.gate.decide("", "t1", "i1")["allowed"])
        self.assertFalse(self.gate.decide(None, "t1", "i1")["allowed"])

    def test_source_case_and_space_normalised(self):
        d = self.gate.decide(" Operator ", "t1", "i1", operator_id="ken")
        self.assertTrue(d["allowed"])

    def test_short_key_refused(self):
        with self.assertRaises(ValueError):
            StopGate(server_key=b"short")

    def test_no_key_means_no_server_stops(self):
        gate = StopGate()
        d = gate.decide("server_verified", "t1", "i1", signature="x" * 64)
        self.assertFalse(d["allowed"])

if __name__ == "__main__":
    unittest.main()
