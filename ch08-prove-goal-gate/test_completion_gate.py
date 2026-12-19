import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from completion_gate import CompletionGate, Criterion, Evidence

H = "a" * 64
GATE = lambda: CompletionGate([Criterion("goal_met", "fact", min_witnesses=1),
                               Criterion("operator_signoff", "attestation")])
SIGNOFF = Evidence("operator_signoff", "operator_input", "op1")

class TestGate(unittest.TestCase):
    def test_operator_input_does_not_satisfy_fact_gate(self):
        ev = [Evidence("goal_met", "operator_input", "op1",
                       witness_id="op1", content_hash=H), SIGNOFF]
        r = GATE().evaluate(ev)
        self.assertFalse(r.can_close); self.assertIn("goal_met", r.unmet[0])
    def test_agent_claim_does_not_satisfy_fact_gate(self):
        ev = [Evidence("goal_met", "agent_claim", "agent1",
                       witness_id="agent1", content_hash=H), SIGNOFF]
        self.assertFalse(GATE().evaluate(ev).can_close)
    def test_independent_witness_satisfies(self):
        ev = [Evidence("goal_met", "recording_proxy", "agent1",
                       witness_id="proxy1", content_hash=H), SIGNOFF]
        self.assertTrue(GATE().evaluate(ev).can_close)
    def test_self_witness_rejected(self):
        ev = [Evidence("goal_met", "tool_output", "agent1",
                       witness_id="agent1", content_hash=H), SIGNOFF]
        self.assertFalse(GATE().evaluate(ev).can_close)
    def test_missing_hash_rejected(self):
        ev = [Evidence("goal_met", "tool_output", "agent1", witness_id="proxy1"), SIGNOFF]
        self.assertFalse(GATE().evaluate(ev).can_close)
    def test_duplicate_witness_counts_once(self):
        gate = CompletionGate([Criterion("goal_met", "fact", min_witnesses=2)])
        ev = [Evidence("goal_met", "tool_output", "a", witness_id="w1", content_hash=H),
              Evidence("goal_met", "signed_bundle", "a", witness_id="w1", content_hash=H)]
        self.assertFalse(gate.evaluate(ev).can_close)
        ev.append(Evidence("goal_met", "external_verifier", "a",
                           witness_id="w2", content_hash=H))
        self.assertTrue(gate.evaluate(ev).can_close)
    def test_close_raises_until_satisfied(self):
        gate = GATE()
        with self.assertRaises(ValueError):
            gate.close([SIGNOFF])
        self.assertFalse(gate.closed)
        gate.close([Evidence("goal_met", "recording_proxy", "a",
                             witness_id="proxy1", content_hash=H), SIGNOFF])
        self.assertTrue(gate.closed)

if __name__ == "__main__":
    unittest.main()
