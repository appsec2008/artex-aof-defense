import itertools
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from event_loop_safety import (Event, SafeEventLoop, SequenceTracker,
                               WakeupBudget)


def events(seqs):
    return [Event(seq, "tick") for seq in seqs]


class SequenceTrackerTests(unittest.TestCase):
    def test_in_order_events_ok(self):
        tracker = SequenceTracker()
        self.assertEqual([tracker.observe(s) for s in range(4)],
                         ["ok"] * 4)
        self.assertEqual(tracker.gaps, [])

    def test_lost_event_shows_as_gap(self):
        tracker = SequenceTracker()
        tracker.observe(0)
        self.assertEqual(tracker.observe(3), "gap")  # 1 and 2 lost
        self.assertEqual(tracker.gaps, [(1, 3)])
        self.assertEqual(tracker.observe(4), "ok")   # resynchronised

    def test_duplicate_and_late_events_flagged(self):
        tracker = SequenceTracker()
        for seq in (0, 1, 2):
            tracker.observe(seq)
        self.assertEqual(tracker.observe(2), "duplicate")
        self.assertEqual(tracker.observe(0), "duplicate")
        self.assertEqual(tracker.duplicates, [2, 0])


class WakeupBudgetTests(unittest.TestCase):
    def test_notifications_coalesce(self):
        budget = WakeupBudget(max_wakeups=10)
        for _ in range(5):
            budget.notify()
        self.assertTrue(budget.consume())
        self.assertEqual(budget.used, 1)        # five notifies, one wake-up
        self.assertEqual(budget.coalesced, 4)
        self.assertFalse(budget.consume())      # nothing pending: no spin

    def test_budget_exhaustion_stops_consumption(self):
        budget = WakeupBudget(max_wakeups=2)
        for _ in range(2):
            budget.notify()
            self.assertTrue(budget.consume())
        budget.notify()
        self.assertFalse(budget.consume())
        self.assertTrue(budget.exhausted)


class SafeEventLoopTests(unittest.TestCase):
    def test_completes_when_events_exhausted(self):
        loop = SafeEventLoop(max_iterations=100)
        result = loop.run(events(range(5)), lambda e: e.seq)
        self.assertEqual(result.stop_reason, "completed")
        self.assertEqual(result.processed, 5)

    def test_max_iterations_bounds_infinite_stream(self):
        loop = SafeEventLoop(max_iterations=10)
        infinite = (Event(i, "tick") for i in itertools.count())
        result = loop.run(infinite, lambda e: e.seq)
        self.assertEqual(result.stop_reason, "max_iterations")
        self.assertEqual(result.processed, 10)

    def test_wakeup_budget_bounds_loop(self):
        loop = SafeEventLoop(max_iterations=100, max_wakeups=3)
        result = loop.run(events(range(50)), lambda e: e.seq)
        self.assertEqual(result.stop_reason, "wakeup_budget")
        self.assertEqual(result.wakeups_used, 3)
        self.assertEqual(result.processed, 3)

    def test_no_progress_stop(self):
        loop = SafeEventLoop(max_iterations=100, no_progress_limit=3)
        result = loop.run(events(range(50)), lambda e: False)
        self.assertEqual(result.stop_reason, "no_progress")
        self.assertEqual(result.processed, 3)

    def test_repeated_same_token_is_no_progress(self):
        loop = SafeEventLoop(max_iterations=100, no_progress_limit=2)
        tokens = iter(["state-a", "state-a", "state-a", "state-b"])
        result = loop.run(events(range(4)), lambda e: next(tokens))
        self.assertEqual(result.stop_reason, "no_progress")
        self.assertEqual(result.processed, 3)  # a, a (stale 1), a (stale 2)

    def test_progress_resets_no_progress_counter(self):
        loop = SafeEventLoop(max_iterations=100, no_progress_limit=2)
        tokens = iter([False, "a", False, "b", False, "c"])
        result = loop.run(events(range(6)), lambda e: next(tokens))
        self.assertEqual(result.stop_reason, "completed")
        self.assertEqual(result.processed, 6)

    def test_gap_recorded_but_loop_continues_by_default(self):
        loop = SafeEventLoop()
        result = loop.run(events([0, 1, 4, 5]), lambda e: e.seq)
        self.assertEqual(result.stop_reason, "completed")
        self.assertEqual(result.gaps, [(2, 4)])

    def test_halt_on_gap_stops_before_acting_on_incomplete_picture(self):
        handled = []
        loop = SafeEventLoop(halt_on_gap=True)
        result = loop.run(events([0, 1, 4, 5]),
                          lambda e: handled.append(e.seq) or e.seq)
        self.assertEqual(result.stop_reason, "sequence_gap")
        self.assertEqual(handled, [0, 1])  # event 4 never handled
        self.assertEqual(result.gaps, [(2, 4)])

    def test_invalid_limits_refused(self):
        with self.assertRaises(ValueError):
            SafeEventLoop(max_iterations=0)
        with self.assertRaises(ValueError):
            WakeupBudget(0)


if __name__ == "__main__":
    unittest.main()
