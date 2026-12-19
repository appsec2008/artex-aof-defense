import copy, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from witness_recorder import WitnessRecorder, redact, contains_credential

REQ = "GET / HTTP/1.1\r\nAuthorization: Bearer abc123secret\r\nCookie: session=xyz\r\n\r\n"
RESP = '{"status": "ok", "token": "live-token-value"}'

class TestRecorder(unittest.TestCase):
    def test_credentials_redacted_before_storage(self):
        r = WitnessRecorder(); rec = r.record(REQ, RESP, ts=1.0)
        stored = rec["request"] + rec["response"]
        for secret in ("abc123secret", "session=xyz", "live-token-value"):
            self.assertNotIn(secret, stored)
        self.assertIn("[REDACTED]", stored)
    def test_redact_form_and_header_shapes(self):
        self.assertNotIn("hunter2", redact("password=hunter2&x=1"))
        self.assertNotIn("k-123", redact("X-Api-Key: k-123"))
        self.assertFalse(contains_credential(redact(REQ)))
    def test_complete_recording_verifies(self):
        r = WitnessRecorder()
        for i in range(3): r.record(f"GET /{i}", "200 OK", ts=float(i))
        self.assertEqual(r.verify(), (True, []))
    def test_gap_detected(self):
        r = WitnessRecorder()
        for i in range(3): r.record(f"GET /{i}", "200 OK", ts=float(i))
        partial = [rec for rec in copy.deepcopy(r.records) if rec["seq"] != 1]
        self.assertEqual(WitnessRecorder.gaps(partial), [1])
        ok, problems = r.verify(partial)
        self.assertFalse(ok); self.assertIn("missing sequence 1", problems)
    def test_edited_response_detected(self):
        r = WitnessRecorder(); r.record("GET /", "200 OK", ts=1.0)
        forged = copy.deepcopy(r.records); forged[0]["response"] = "500 ERR"
        ok, problems = r.verify(forged)
        self.assertFalse(ok); self.assertTrue(any("mismatch" in p for p in problems))
    def test_unredacted_import_flagged(self):
        r = WitnessRecorder(); r.record("GET /", "200 OK", ts=1.0)
        bad = copy.deepcopy(r.records)
        bad[0]["request"] = "Authorization: Bearer still-live"
        ok, problems = r.verify(bad)
        self.assertFalse(ok)
        self.assertTrue(any("unredacted credential" in p for p in problems))

if __name__ == "__main__":
    unittest.main()
