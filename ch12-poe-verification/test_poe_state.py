import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from poe_state import PoEStateMachine, IllegalTransition

H = "b" * 64

class TestPoE(unittest.TestCase):
    def test_l0_means_not_proven(self):
        m = PoEStateMachine("F-1")
        self.assertEqual((m.state, m.level, m.is_proven), ("unverified", "L0", False))
    def test_happy_path_to_verified(self):
        m = PoEStateMachine("F-1")
        m.transition("claimed", "agent1", ts=1.0, claim="observed X", witness=H)
        self.assertEqual((m.level, m.is_proven), ("L1", False))
        m.transition("verified", "reviewer1", ts=2.0, witness=H, verifier_id="reviewer1")
        self.assertEqual((m.level, m.is_proven), ("L2", True))
        self.assertEqual(m.audit.verify(), (True, None))
        self.assertEqual(len(m.audit.records), 2)
    def test_direct_jump_to_verified_rejected(self):
        m = PoEStateMachine("F-1")
        with self.assertRaises(IllegalTransition):
            m.transition("verified", "r1", witness=H, verifier_id="r1")
        self.assertEqual(m.state, "unverified")
    def test_claim_requires_claim_and_witness(self):
        m = PoEStateMachine("F-1")
        with self.assertRaises(IllegalTransition):
            m.transition("claimed", "a1", witness=H)
        with self.assertRaises(IllegalTransition):
            m.transition("claimed", "a1", claim="observed X")
        with self.assertRaises(IllegalTransition):
            m.transition("claimed", "a1", claim="observed X", witness="not-a-hash")
    def test_self_verification_rejected(self):
        m = PoEStateMachine("F-1")
        m.transition("claimed", "agent1", claim="observed X", witness=H)
        with self.assertRaises(IllegalTransition):
            m.transition("verified", "agent1", witness=H, verifier_id="agent1")
        self.assertFalse(m.is_proven)
    def test_downgrade_and_repeat_rejected(self):
        m = PoEStateMachine("F-1")
        m.transition("claimed", "a1", claim="c", witness=H)
        with self.assertRaises(IllegalTransition):
            m.transition("unverified", "a1")
        with self.assertRaises(IllegalTransition):
            m.transition("claimed", "a1", claim="c", witness=H)
        m.transition("verified", "r1", witness=H, verifier_id="r1")
        with self.assertRaises(IllegalTransition):
            m.transition("claimed", "a1", claim="c", witness=H)

if __name__ == "__main__":
    unittest.main()
