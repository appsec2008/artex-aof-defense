import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from intent_ticket import TicketStore

T0 = 1_700_000_000.0


class TicketStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = TicketStore()
        self.store.create_ticket("T-1", "Verify finding F-1")

    def tearDown(self):
        self.store.close()

    def test_claim_then_second_claim_denied_while_lease_live(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.assertIsNotNone(claim)
        self.assertEqual(claim.fencing_token, 1)
        self.assertIsNone(self.store.claim("T-1", "agent-b", 60, now=T0 + 1))

    def test_claim_unknown_or_done_ticket_denied(self):
        self.assertIsNone(self.store.claim("nope", "agent-a", 60, now=T0))
        claim = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.assertTrue(self.store.complete(claim, "verified", now=T0 + 5))
        self.assertIsNone(self.store.claim("T-1", "agent-b", 60, now=T0 + 6))
        self.assertEqual(self.store.get("T-1")["result"], "verified")

    def test_expired_lease_can_be_reclaimed_with_higher_token(self):
        first = self.store.claim("T-1", "agent-a", 60, now=T0)
        second = self.store.claim("T-1", "agent-b", 60, now=T0 + 61)
        self.assertIsNotNone(second)
        self.assertGreater(second.fencing_token, first.fencing_token)

    def test_stale_writer_fenced_after_reclaim(self):
        stale = self.store.claim("T-1", "agent-a", 60, now=T0)
        current = self.store.claim("T-1", "agent-b", 60, now=T0 + 61)
        # The paused worker wakes up and tries to write: all rejected.
        self.assertFalse(self.store.heartbeat(stale, 60, now=T0 + 62))
        self.assertFalse(self.store.complete(stale, "stale result",
                                             now=T0 + 62))
        self.assertFalse(self.store.release(stale, now=T0 + 62))
        # The current owner's write lands and is not overwritten.
        self.assertTrue(self.store.complete(current, "real result",
                                            now=T0 + 63))
        self.assertEqual(self.store.get("T-1")["result"], "real result")

    def test_write_after_own_lease_expires_rejected_even_without_reclaim(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.assertFalse(self.store.complete(claim, "too late", now=T0 + 61))
        self.assertFalse(self.store.heartbeat(claim, 60, now=T0 + 61))

    def test_heartbeat_extends_lease(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.assertTrue(self.store.heartbeat(claim, 60, now=T0 + 50))
        # Original expiry (T0+60) passes; the extended lease still holds.
        self.assertIsNone(self.store.claim("T-1", "agent-b", 60, now=T0 + 70))
        self.assertTrue(self.store.complete(claim, "done", now=T0 + 100))

    def test_release_returns_ticket_and_fences_old_claim(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.assertTrue(self.store.release(claim, now=T0 + 1))
        self.assertFalse(self.store.complete(claim, "late", now=T0 + 2))
        nxt = self.store.claim("T-1", "agent-b", 60, now=T0 + 2)
        self.assertGreater(nxt.fencing_token, claim.fencing_token)

    def test_crash_recovery_recovers_expired_and_fences_dead_owner(self):
        dead = self.store.claim("T-1", "agent-a", 60, now=T0)
        self.store.create_ticket("T-2", "Other work")
        live = self.store.claim("T-2", "agent-b", 600, now=T0)
        # agent-a crashes (never completes); after its lease, recovery
        # returns only T-1, and the dead owner's token is fenced.
        self.assertEqual(self.store.recover_expired(now=T0 + 61), ["T-1"])
        self.assertEqual(self.store.get("T-1")["status"], "open")
        self.assertFalse(self.store.complete(dead, "zombie", now=T0 + 62))
        self.assertTrue(self.store.complete(live, "done", now=T0 + 62))

    def test_concurrent_claims_exactly_one_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tickets.db")
            setup = TicketStore(path)
            setup.create_ticket("T-1", "contended")
            setup.close()
            stores = [TicketStore(path) for _ in range(8)]
            barrier = threading.Barrier(8)
            results = []

            def contend(i):
                barrier.wait()
                results.append(stores[i].claim("T-1", f"agent-{i}", 60,
                                               now=T0))
            threads = [threading.Thread(target=contend, args=(i,))
                       for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            for s in stores:
                s.close()
            winners = [r for r in results if r is not None]
            self.assertEqual(len(winners), 1)

    def test_nonpositive_lease_refused(self):
        with self.assertRaises(ValueError):
            self.store.claim("T-1", "agent-a", 0, now=T0)


if __name__ == "__main__":
    unittest.main()
