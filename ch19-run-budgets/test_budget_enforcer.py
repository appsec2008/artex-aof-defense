import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from artex_defense.audit import AuditLog
from budget_enforcer import (BudgetEnforcer, BudgetStoreUnavailable,
                             FailingBudgetStore, InMemoryBudgetStore)


def make(**kw):
    defaults = dict(token_limit=100_000, time_limit_s=3600,
                    request_limit=50, wrapup_reserve_tokens=20_000)
    defaults.update(kw)
    return BudgetEnforcer(**defaults)


class BudgetTests(unittest.TestCase):
    def test_admission_reserves_without_spending(self):
        b = make()
        d = b.admit(50_000)
        self.assertTrue(d.allowed)
        self.assertEqual(b.remaining()[0], 50_000)   # hold, not spend
        b.release(d.reservation_id)
        self.assertEqual(b.remaining()[0], 100_000)

    def test_reservations_block_over_admission(self):
        b = make()
        self.assertTrue(b.admit(70_000).allowed)
        # 30k left, 20k fenced as wrap-up reserve: 20k cannot be admitted
        self.assertFalse(b.admit(20_000).allowed)
        self.assertTrue(b.admit(10_000).allowed)

    def test_wrapup_reserve_is_fenced(self):
        b = make(token_limit=30_000)
        self.assertFalse(b.admit(15_000).allowed)    # would eat reserve
        self.assertTrue(b.admit(10_000).allowed)

    def test_settle_charges_actual_and_frees_hold(self):
        b = make()
        d = b.admit(50_000)
        self.assertTrue(b.settle(d.reservation_id, 40_000).allowed)
        self.assertEqual(b.remaining()[0], 60_000)

    def test_overspend_is_charged_in_full(self):
        b = make()
        d = b.admit(10_000)
        b.settle(d.reservation_id, 95_000)
        self.assertFalse(b.admit(1).allowed)         # reserve breached
        self.assertTrue(b.exhausted())

    def test_request_and_time_budgets(self):
        now = [0.0]
        b = make(request_limit=1, time_limit_s=10, clock=lambda: now[0])
        d = b.admit(100, est_requests=1)
        b.settle(d.reservation_id, 100, actual_requests=1)
        self.assertFalse(b.admit(100).allowed)       # requests gone
        b2 = make(time_limit_s=10, clock=lambda: now[0])
        now[0] = 11.0
        self.assertFalse(b2.admit(100).allowed)      # time gone

    def test_fail_closed_when_store_down_at_load(self):
        # The seedBudget finding: unknown restored spend must not read
        # as zero spend.
        b = make(store=FailingBudgetStore())
        d = b.admit(1)
        self.assertFalse(d.allowed)
        self.assertIn("failing closed", d.reason)
        self.assertTrue(b.exhausted())

    def test_fail_closed_when_store_dies_mid_run(self):
        class DiesOnSave(InMemoryBudgetStore):
            def save(self, state):
                raise BudgetStoreUnavailable("down")
        b = make(store=DiesOnSave())
        self.assertFalse(b.admit(100).allowed)
        self.assertFalse(b.admit(100).allowed)       # stays closed

    def test_restored_spend_counts(self):
        store = InMemoryBudgetStore({"tokens": 90_000, "requests": 3})
        b = make(store=store)
        self.assertFalse(b.admit(1).allowed)         # only reserve left

    def test_forced_wrapup_preserves_conclusions(self):
        audit = AuditLog()
        b = make(audit=audit)
        b.record_conclusion("host A exposes an admin panel")
        b.record_conclusion("host B is patched")
        d = b.admit(80_000)
        b.settle(d.reservation_id, 80_000)
        self.assertTrue(b.exhausted())
        report = b.wrap_up()
        self.assertEqual(report["conclusions"],
                         ["host A exposes an admin panel",
                          "host B is patched"])
        self.assertFalse(b.admit(1).allowed)         # no more work
        self.assertEqual(audit.verify(), (True, None))


if __name__ == "__main__":
    unittest.main()
