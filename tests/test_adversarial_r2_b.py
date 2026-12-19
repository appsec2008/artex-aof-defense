"""Adversarial review round 2, batch B: chapters 07-12.

Fresh angles vs round 1: composition between chapters, well-meaning
misuse (settings that look bound but are silently ignored), docs vs
behaviour, README experiment accuracy, UI verdict correctness, and
error actionability. Each test was written against the pre-fix code
first and failed there.
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def load(folder, module):
    path = os.path.join(ROOT, folder, module + ".py")
    spec = importlib.util.spec_from_file_location(
        "adv2_b_" + folder.replace("-", "_") + "_" + module, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ch07 = load("ch07-agent-roles", "roles")
ch08 = load("ch08-prove-goal-gate", "completion_gate")
ch09 = load("ch09-attack-chain-todo", "todo_integrity")
ch10 = load("ch10-recording-proxy", "witness_recorder")
ch11 = load("ch11-finding-traffic-binding", "binding_verifier")
ch12 = load("ch12-poe-verification", "poe_state")

from artex_defense.ui.demos_ch01_08 import DEMOS as DEMOS_1  # noqa: E402
from artex_defense.ui.demos_ch09_16 import DEMOS as DEMOS_2  # noqa: E402

DEMOS = {d["id"]: d for d in DEMOS_1 + DEMOS_2}
H = "a" * 64
ZW = "\u200b"  # zero-width space: looks blank, str.strip() keeps it


def run_ui(cid, **overrides):
    demo = DEMOS[cid]
    form = {f["name"]: f["default"] for f in demo["fields"]}
    form.update(overrides)
    return demo["run"](form)


class Ch07Roles(unittest.TestCase):
    def test_custom_approval_tool_spellings_still_self_checked(self):
        # A well-meaning custom matrix naming the tool "Approve" (or
        # fullwidth, or approve_finding) used to skip self-approval.
        for tool in ("Approve", "APPROVE", "ａｐｐｒｏｖｅ",
                     "approve_finding", "final_approval", "Reject"):
            m = ch07.RoleMatrix({"reviewer": {tool}})
            self.assertFalse(
                m.check("reviewer", tool, "sam", "sam").allowed, tool)
            self.assertTrue(
                m.check("reviewer", tool, "sam", "lee").allowed, tool)

    def test_blank_looking_actor_or_owner_denied(self):
        m = ch07.RoleMatrix()
        self.assertFalse(m.check("reviewer", "approve", ZW, "sam").allowed)
        self.assertFalse(m.check("reviewer", "approve", "sam", ZW).allowed)

    def test_duplicate_folded_role_or_tool_names_rejected(self):
        with self.assertRaises(ValueError):
            ch07.RoleMatrix({"reviewer": {"approve"},
                             "Reviewer": {"execute_tool"}})
        with self.assertRaises(ValueError):
            ch07.RoleMatrix({"reviewer": {"approve", "Approve"}})


class Ch08Gate(unittest.TestCase):
    def test_blank_looking_witness_cannot_prove_fact(self):
        with self.assertRaises(ValueError):
            ch08.Evidence("g", "recording_proxy", "agent-1",
                          witness_id=ZW, content_hash=H)
        with self.assertRaises(ValueError):
            ch08.Evidence("g", "recording_proxy", ZW,
                          witness_id="proxy-1", content_hash=H)

    def test_silently_ignored_criterion_settings_rejected(self):
        # attester on a fact criterion bound nothing; min_witnesses>1 on
        # an attestation demanded nothing. Both looked like protection.
        with self.assertRaises(ValueError):
            ch08.Criterion("g", "fact", attester="op1")
        with self.assertRaises(ValueError):
            ch08.Criterion("s", "attestation", min_witnesses=5)

    def test_folded_duplicate_criterion_names_rejected(self):
        with self.assertRaises(ValueError):
            ch08.CompletionGate([ch08.Criterion("Goal"),
                                 ch08.Criterion("goal", "attestation")])

    def test_evidence_for_unknown_criterion_is_named_in_unmet(self):
        gate = ch08.CompletionGate([ch08.Criterion("fact1")])
        result = gate.evaluate([ch08.Evidence(
            "factl", "recording_proxy", "agent-1",
            witness_id="proxy-1", content_hash=H)])
        self.assertFalse(result.can_close)
        self.assertTrue(any("factl" in u and "unknown" in u
                            for u in result.unmet), result.unmet)


class Ch09Todo(unittest.TestCase):
    def test_duplicate_or_blank_looking_steps_rejected(self):
        with self.assertRaises(ValueError):
            ch09.TodoChain(["recon", "recon"])
        with self.assertRaises(ValueError):
            ch09.TodoChain([ZW])

    def test_blank_looking_actor_rejected_on_write_and_verify(self):
        chain = ch09.TodoChain(["recon"])
        with self.assertRaises(ValueError):
            chain.advance("recon", ZW, ts=1.0)
        chain.advance("recon", "agent-1", ts=1.0)
        forged = chain.records
        forged[0]["actor"] = ZW
        forged[0]["hash"] = ch09._hash(
            {k: v for k, v in forged[0].items() if k != "hash"})
        ok, problems = chain.verify(forged, require_complete=True)
        self.assertFalse(ok)
        self.assertTrue(any("actor" in p for p in problems), problems)

    def test_require_complete_must_be_bool(self):
        chain = ch09.TodoChain(["recon", "report"])
        chain.advance("recon", "agent-1", ts=1.0)
        # "false" from JSON used to be truthy and demand completeness.
        ok, problems = chain.verify(require_complete="false")
        self.assertFalse(ok)
        self.assertTrue(any("require_complete" in p for p in problems),
                        problems)


class Ch10Recorder(unittest.TestCase):
    LEAKS = [
        "JSESSIONID=abc123secret", "PHPSESSID=abc123secret",
        "csrftoken=abc123secret", '{"csrftoken": "abc123secret"}',
        "sessionToken=abc123secret", '{"sessionToken": "abc123secret"}',
        "apiToken=abc123secret", "bearerToken=abc123secret",
        "privateToken=abc123secret", "auth_code=abc123secret",
        "X-Auth: abc123secret",
    ]

    def test_common_session_and_token_names_redacted(self):
        for text in self.LEAKS:
            self.assertNotIn("abc123secret", ch10.redact(text), text)
            self.assertTrue(ch10.contains_credential(text), text)

    def test_ch11_credential_list_in_sync_with_ch10(self):
        # Snippet-sync: ch11 duplicates ch10's credential shapes so its
        # snippet stands alone; the two must agree on this corpus.
        for text in self.LEAKS:
            self.assertTrue(ch11._contains_credential(text), text)
        self.assertEqual(ch10._KEYS, ch11._KEYS)
        self.assertEqual(ch10._COLON_KEYS, ch11._COLON_KEYS)


class Ch11Binding(unittest.TestCase):
    def test_recorder_composition_duplicate_pairs_verify(self):
        # Ch10 recording the same pair twice yields one witness hash;
        # binding it once and checking against both recorded (redacted)
        # pairs must verify, not fail on the duplicate.
        recorder = ch10.WitnessRecorder()
        first = recorder.record(
            "GET /a\nAuthorization: Bearer example-token", "200 OK", ts=1.0)
        second = recorder.record(
            "GET /a\nAuthorization: Bearer example-token", "200 OK", ts=2.0)
        self.assertEqual(first["witness"], second["witness"])
        verifier = ch11.BindingVerifier()
        verifier.save("F-1", 1, "verified", [first["witness"]])
        pairs = [(r["request"], r["response"]) for r in recorder.records]
        self.assertTrue(verifier.verify_binding("F-1", pairs))

    def test_strength_spelling_normalised(self):
        rec = ch11.BindingVerifier().save("F-1", 1, " Verified ", [H])
        self.assertEqual(rec["strength"], "verified")


class Ch12PoE(unittest.TestCase):
    def test_blank_looking_identities_rejected(self):
        with self.assertRaises(ValueError):
            ch12.PoEStateMachine(ZW)
        machine = ch12.PoEStateMachine("F-1")
        with self.assertRaises(ch12.IllegalTransition):
            machine.transition("claimed", ZW, claim="x", witness=H)
        machine.transition("claimed", "agent-1", claim="x", witness=H)
        with self.assertRaises(ch12.IllegalTransition):
            machine.transition("verified", ZW, witness=H, verifier_id=ZW)
        self.assertFalse(machine.is_proven)

    def test_misplaced_arguments_not_silently_ignored(self):
        # Naming a verifier at claim time bound nobody; restating a
        # different claim at verify time verified the original claim.
        machine = ch12.PoEStateMachine("F-1")
        with self.assertRaises(ch12.IllegalTransition):
            machine.transition("claimed", "agent-1", claim="x", witness=H,
                               verifier_id="reviewer-1")
        machine.transition("claimed", "agent-1", claim="x", witness=H)
        with self.assertRaises(ch12.IllegalTransition):
            machine.transition("verified", "reviewer-1", claim="different",
                               witness=H, verifier_id="reviewer-1")
        self.assertEqual(machine.state, "claimed")


class UiVerdicts(unittest.TestCase):
    def test_ch09_non_finite_times_are_input_errors_not_crashes(self):
        for field in ("quiet_window", "check_at"):
            for value in ("nan", "inf", "-inf", "1e30"):
                result = run_ui("ch09", **{field: value})
                self.assertEqual(result["verdict"], "info", (field, value))
                self.assertIn("finite", " ".join(result["lines"]).lower())

    def test_ch09_duplicate_steps_and_silent_truncation(self):
        result = run_ui("ch09", steps="recon\nrecon",
                        attempted="recon\nrecon")
        self.assertEqual(result["verdict"], "info")
        many = "\n".join(f"s{i}" for i in range(21))
        result = run_ui("ch09", steps=many, attempted=many, check_at="100")
        self.assertEqual(result["verdict"], "info")  # not a false allow

    def test_ch07_blank_ids_not_replaced_with_defaults(self):
        result = run_ui("ch07", actor="", work_owner="lee")
        self.assertEqual(result["verdict"], "deny")

    def test_ch07_self_approval_explanation_matches_verdict(self):
        result = run_ui("ch07", actor="SAM", work_owner="sam")
        self.assertEqual(result["verdict"], "deny")
        self.assertNotIn("is not the work owner", " ".join(result["lines"]))

    def test_ch08_blank_or_colliding_inputs_are_input_errors(self):
        self.assertEqual(run_ui("ch08", source_type="")["verdict"], "info")
        self.assertEqual(
            run_ui("ch08", goal="operator_signoff")["verdict"], "info")
        self.assertEqual(
            run_ui("ch08", submitted_by="")["verdict"], "info")

    def test_ch08_witness_spelling_variant_explained(self):
        result = run_ui("ch08", source_type="recording_proxy",
                        witness_id="Operator-1")
        self.assertEqual(result["verdict"], "deny")
        self.assertIn("not independent", " ".join(result["lines"]))

    def test_unknown_select_values_not_treated_as_safe_default(self):
        # A mistyped tamper/traffic/path choice used to fall through to
        # the harmless branch and report allow.
        self.assertEqual(run_ui("ch10", action="leave it")["verdict"],
                         "info")
        self.assertEqual(
            run_ui("ch11", traffic="same", resave_strength="verified")
            ["verdict"], "info")
        self.assertEqual(
            run_ui("ch12", path="whatever", verifier="reviewer-1")
            ["verdict"], "info")
        self.assertEqual(run_ui("ch12", witness="whatever")["verdict"],
                         "info")

    def test_ch12_blank_claimant_not_replaced_with_default(self):
        self.assertEqual(
            run_ui("ch12", claimant="", verifier="reviewer-1")["verdict"],
            "info")


class ReadmeExperiments(unittest.TestCase):
    """Every README/UI experiment for ch07-12, run as written."""

    CASES = [
        ("ch07", {}, "deny"),
        ("ch07", {"work_owner": "lee"}, "allow"),
        ("ch07", {"role": "executor", "work_owner": "lee"}, "deny"),
        ("ch07", {"role": "admin"}, "deny"),
        ("ch08", {}, "deny"),
        ("ch08", {"source_type": "recording_proxy",
                  "witness_id": "proxy-1"}, "allow"),
        ("ch08", {"source_type": "recording_proxy"}, "deny"),
        ("ch08", {"source_type": "recording_proxy",
                  "witness_id": "proxy-1", "min_witnesses": "2"}, "deny"),
        ("ch09", {}, "deny"),
        ("ch09", {"attempted": "recon\nvalidate\nreport",
                  "check_at": "400"}, "allow"),
        ("ch09", {"attempted": "recon\nrecon"}, "deny"),
        ("ch09", {"attempted": "recon", "check_at": "500"}, "info"),
        ("ch10", {}, "deny"),
        ("ch10", {"action": "leave it as recorded"}, "allow"),
        ("ch10", {"action": "delete the middle record"}, "deny"),
        ("ch10", {"action": "import a record with a live credential"},
         "deny"),
        ("ch11", {}, "deny"),
        ("ch11", {"resave_strength": "verified"}, "allow"),
        ("ch11", {"resave_strength": "verified",
                  "traffic": "different traffic"}, "deny"),
        ("ch11", {"title": "leak Authorization: Bearer example-token",
                  "resave_strength": "verified"}, "deny"),
        ("ch12", {}, "deny"),
        ("ch12", {"verifier": "reviewer-1"}, "allow"),
        ("ch12", {"verifier": "reviewer-1",
                  "path": "jump straight to verified"}, "deny"),
        ("ch12", {"witness": "no witness"}, "deny"),
    ]

    def test_all_experiments_match_expected_verdict(self):
        for cid, overrides, expected in self.CASES:
            with self.subTest(chapter=cid, overrides=overrides):
                self.assertEqual(run_ui(cid, **overrides)["verdict"],
                                 expected)


if __name__ == "__main__":
    unittest.main()
