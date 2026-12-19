import os, sys, unittest
from email.utils import formatdate
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from egress_governor import EgressGovernor, parse_retry_after, should_cache

class FakeClock:
    def __init__(self): self.now = 1000.0
    def __call__(self): return self.now
    def advance(self, secs): self.now += secs

class GovernorTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.gov = EgressGovernor(rate_per_sec=1.0, burst=2,
                                  max_concurrency=2, clock=self.clock)

    def test_token_bucket_burst_then_rate_limit_then_refill(self):
        self.assertTrue(self.gov.acquire("a.example.com")[0]); self.gov.release("a.example.com")
        self.assertTrue(self.gov.acquire("a.example.com")[0]); self.gov.release("a.example.com")
        ok, why, wait = self.gov.acquire("a.example.com")
        self.assertFalse(ok); self.assertEqual(why, "rate limit")
        self.assertAlmostEqual(wait, 1.0)
        self.clock.advance(1.0)
        self.assertTrue(self.gov.acquire("a.example.com")[0])

    def test_limits_are_per_target(self):
        for _ in range(2):
            self.gov.acquire("a.example.com"); self.gov.release("a.example.com")
        self.assertFalse(self.gov.acquire("a.example.com")[0])
        self.assertTrue(self.gov.acquire("b.example.com")[0])

    def test_concurrency_cap_and_release(self):
        gov = EgressGovernor(rate_per_sec=100, burst=100,
                             max_concurrency=2, clock=self.clock)
        self.assertTrue(gov.acquire("a.example.com")[0])
        self.assertTrue(gov.acquire("a.example.com")[0])
        ok, why, _ = gov.acquire("a.example.com")
        self.assertFalse(ok); self.assertIn("concurrency", why)
        gov.release("a.example.com")
        self.assertTrue(gov.acquire("a.example.com")[0])

    def test_retry_after_seconds_cooldown(self):
        self.gov.note_response("a.example.com", 429, {"Retry-After": "30"})
        ok, why, wait = self.gov.acquire("a.example.com")
        self.assertFalse(ok); self.assertIn("Retry-After", why)
        self.assertAlmostEqual(wait, 30.0)
        self.clock.advance(31)
        self.assertTrue(self.gov.acquire("a.example.com")[0])

    def test_retry_after_http_date(self):
        wall = FakeClock(); wall.now = 1_700_000_000.0
        gov = EgressGovernor(clock=self.clock, wall_clock=wall)
        wait = gov.note_response(
            "a.example.com", 503,
            {"Retry-After": formatdate(wall.now + 60, usegmt=True)})
        self.assertAlmostEqual(wait, 60.0)
        self.assertFalse(gov.acquire("a.example.com")[0])
        self.assertIsNone(parse_retry_after("not-a-date", wall.now))

    def test_slot_context_manager(self):
        with self.gov.slot("a.example.com"):
            pass
        self.gov.note_response("a.example.com", 429, {"Retry-After": "5"})
        with self.assertRaises(RuntimeError):
            with self.gov.slot("a.example.com"):
                pass

    def test_cache_poisoning_guard(self):
        self.assertFalse(should_cache(403, {"Set-Cookie": "sid=x"})[0])
        self.assertFalse(should_cache(404, {"set-cookie": "sid=x"})[0])
        self.assertFalse(should_cache(200, {"Cache-Control": "no-store"})[0])
        self.assertFalse(should_cache(500, {})[0])
        self.assertTrue(should_cache(200, {"Cache-Control": "max-age=60"})[0])

if __name__ == "__main__":
    unittest.main()
