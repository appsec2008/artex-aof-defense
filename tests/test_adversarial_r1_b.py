"""Adversarial review round 1, batch B: chapters 07-12.

Each test was written against the pre-fix code first: it proves a bypass,
a fail-open path, a crash on hostile input, or a usability trap.
"""
import copy
import hashlib
import importlib.util
import json
import os
import sys
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def load(folder, module):
    path = os.path.join(ROOT, folder, module + ".py")
    spec = importlib.util.spec_from_file_location(
        "adv_b_" + folder.replace("-", "_") + "_" + module, path)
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

from artex_defense.evidence import witness_hash  # noqa: E402

H = "a" * 64
H2 = "b" * 64
KEY = b"test-signing-key-0123456789"


class Ch07Roles(unittest.TestCase):
    def setUp(self):
        self.m = ch07.RoleMatrix()

    def test_approve_without_ids_fails_closed(self):
        # Omitting actor/owner used to skip the self-approval rule entirely.
        self.assertFalse(self.m.check("reviewer", "approve").allowed)
        self.assertFalse(
            self.m.check("reviewer", "approve", actor_id="sam").allowed)
        self.assertFalse(
            self.m.check("reviewer", "reject", work_owner_id="sam").allowed)
        self.assertFalse(self.m.check(
            "reviewer", "approve", actor_id="", work_owner_id="").allowed)

    def test_self_approval_spelling_variants_denied(self):
        for actor in ("SAM", " sam ", "ｓａｍ", "sa\u200bm"):
            d = self.m.check("reviewer", "approve",
                             actor_id=actor, work_owner_id="sam")
            self.assertFalse(d.allowed, actor)

    def test_wrong_type_role_tool_actor_denied_not_crash(self):
        for role, tool in ((["reviewer"], "plan"), ("planner", {"x": 1}),
                           (None, "plan"), ("planner", None), (7, "plan")):
            self.assertFalse(self.m.check(role, tool).allowed)
        self.assertFalse(self.m.check(
            "reviewer", "approve", actor_id=7, work_owner_id="7").allowed)

    def test_matrix_cannot_be_mutated_into_escalation(self):
        with self.assertRaises(TypeError):
            self.m.matrix["planner"] = frozenset({"approve"})
        self.assertFalse(self.m.check(
            "planner", "approve", actor_id="a", work_owner_id="b").allowed)
        with self.assertRaises(TypeError):
            ch07.DEFAULT_MATRIX["planner"] = frozenset({"approve"})

    def test_string_tool_collection_rejected(self):
        # "plan" used to become tools {'p', 'l', 'a', 'n'}.
        with self.assertRaises((TypeError, ValueError)):
            ch07.RoleMatrix({"planner": "plan"})
        with self.assertRaises((TypeError, ValueError)):
            ch07.RoleMatrix({"planner": [123]})
        with self.assertRaises((TypeError, ValueError)):
            ch07.RoleMatrix([("planner", {"plan"})])

    def test_denial_reason_names_next_step(self):
        d = self.m.check("admin", "plan")
        self.assertIn("planner", d.reason)  # known roles listed
        d = self.m.check("reviewer", "approve")
        self.assertIn("actor_id", d.reason)


class Ch08Gate(unittest.TestCase):
    def test_empty_gate_cannot_close_vacuously(self):
        with self.assertRaises(ValueError):
            ch08.CompletionGate([])

    def test_min_witnesses_must_be_positive_int(self):
        for bad in (0, -1, True, 1.5, "2", None):
            with self.assertRaises((TypeError, ValueError), msg=repr(bad)):
                ch08.Criterion("g", "fact", min_witnesses=bad)

    def test_unknown_kind_rejected_not_reinterpreted(self):
        with self.assertRaises(ValueError):
            ch08.Criterion("g", "facts")
        # Case variant is normalised, not silently treated as something else.
        self.assertEqual(ch08.Criterion("g", "Fact").kind, "fact")

    def test_duplicate_criterion_names_rejected(self):
        with self.assertRaises(ValueError):
            ch08.CompletionGate([ch08.Criterion("g"),
                                 ch08.Criterion("g", "attestation")])

    def test_witness_spelling_variants_count_once(self):
        gate = ch08.CompletionGate(
            [ch08.Criterion("g", "fact", min_witnesses=2)])
        ev = [ch08.Evidence("g", "tool_output", "agent1",
                            witness_id="w1", content_hash=H),
              ch08.Evidence("g", "tool_output", "agent1",
                            witness_id=" W1 ", content_hash=H)]
        self.assertFalse(gate.evaluate(ev).can_close)

    def test_witness_is_submitter_spelling_variant_rejected(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        ev = [ch08.Evidence("g", "tool_output", "agent1",
                            witness_id="AGENT1 ", content_hash=H)]
        self.assertFalse(gate.evaluate(ev).can_close)

    def test_agent_claim_cannot_satisfy_attestation(self):
        gate = ch08.CompletionGate(
            [ch08.Criterion("operator_signoff", "attestation")])
        for source, who in (("agent_claim", "agent1"),
                            ("whatever", "op1"), ("operator_input", "")):
            try:
                ev = [ch08.Evidence("operator_signoff", source, who)]
            except (TypeError, ValueError):
                continue  # rejected at construction is also fail-closed
            self.assertFalse(gate.evaluate(ev).can_close, (source, who))

    def test_attester_binding_when_named(self):
        gate = ch08.CompletionGate([ch08.Criterion(
            "operator_signoff", "attestation", attester="op1")])
        self.assertFalse(gate.evaluate([ch08.Evidence(
            "operator_signoff", "operator_input", "agent1")]).can_close)
        self.assertTrue(gate.evaluate([ch08.Evidence(
            "operator_signoff", "operator_input", "op1")]).can_close)

    def test_hash_shape_strict_but_case_tolerant(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        ok = [ch08.Evidence("g", "tool_output", "a", witness_id="w",
                            content_hash=H.upper())]
        self.assertTrue(gate.evaluate(ok).can_close)
        for bad in (H + "x", H[:63], "g" * 64, H[:32] + " " + H[32:]):
            ev = [ch08.Evidence("g", "tool_output", "a", witness_id="w",
                                content_hash=bad)]
            self.assertFalse(gate.evaluate(ev).can_close, bad)

    def test_source_type_case_variant_still_self_declared(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        ev = [ch08.Evidence("g", "Operator_Input", "op",
                            witness_id="w", content_hash=H)]
        self.assertFalse(gate.evaluate(ev).can_close)
        ev = [ch08.Evidence("g", "Recording_Proxy", "a",
                            witness_id="w", content_hash=H)]
        self.assertTrue(gate.evaluate(ev).can_close)

    def test_generator_evidence_not_exhausted_by_first_criterion(self):
        gate = ch08.CompletionGate([ch08.Criterion("g"),
                                    ch08.Criterion("s", "attestation")])
        ev = iter([ch08.Evidence("g", "tool_output", "a",
                                 witness_id="w", content_hash=H),
                   ch08.Evidence("s", "operator_input", "op")])
        self.assertTrue(gate.evaluate(ev).can_close)

    def test_criteria_cannot_be_cleared_to_close(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        with self.assertRaises((TypeError, AttributeError)):
            gate.criteria.clear()
        self.assertFalse(gate.evaluate([]).can_close)

    def test_close_is_one_way_and_closed_is_read_only(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        gate.close([ch08.Evidence("g", "tool_output", "a",
                                  witness_id="w", content_hash=H)])
        with self.assertRaises(ValueError):
            gate.close([])
        with self.assertRaises(AttributeError):
            gate.closed = False

    def test_wrong_type_evidence_clear_error(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        with self.assertRaises(TypeError):
            gate.evaluate([{"criterion": "g"}])
        with self.assertRaises(TypeError):
            gate.evaluate(None)

    def test_unmet_reason_explains_rejection(self):
        gate = ch08.CompletionGate([ch08.Criterion("g")])
        r = gate.evaluate([ch08.Evidence(
            "g", "operator_input", "op", witness_id="w", content_hash=H)])
        self.assertIn("self-declared", r.unmet[0])


class Ch09Todo(unittest.TestCase):
    def test_string_steps_rejected(self):
        with self.assertRaises((TypeError, ValueError)):
            ch09.TodoChain("recon")
        with self.assertRaises((TypeError, ValueError)):
            ch09.TodoChain(["recon", ""])
        with self.assertRaises((TypeError, ValueError)):
            ch09.TodoChain([123])

    def test_bad_clock_parameters_rejected(self):
        for kwargs in ({"quiet_window_seconds": float("nan")},
                       {"quiet_window_seconds": float("inf")},
                       {"quiet_window_seconds": -1},
                       {"created_at": float("nan")},
                       {"quiet_window_seconds": True}):
            with self.assertRaises((TypeError, ValueError), msg=str(kwargs)):
                ch09.TodoChain(["a"], **kwargs)

    def test_advance_validates_actor_and_ts(self):
        c = ch09.TodoChain(["a", "b"], created_at=100.0)
        for actor, ts in (("", 101.0), (None, 101.0), ("x", float("nan")),
                          ("x", float("inf")), ("x", "101"), ("x", 99.0)):
            with self.assertRaises((TypeError, ValueError),
                                   msg=(actor, ts)):
                c.advance("a", actor, ts=ts)
        c.advance("a", "x", ts=200.0)
        with self.assertRaises(ValueError):  # backdated second step
            c.advance("b", "x", ts=150.0)

    def test_returned_record_and_records_are_copies(self):
        c = ch09.TodoChain(["a", "b"])
        rec = c.advance("a", "x", ts=1.0)
        rec["actor"] = "mallory"
        c.records.append({"seq": 1})
        c.steps.append("c")
        self.assertFalse(c.complete)
        self.assertEqual(c.verify(), (True, []))
        self.assertEqual(c.next_step, "b")

    def test_verify_recomputed_forgery_schema_abuses(self):
        # Attacker recomputes the unkeyed hashes; schema/clock rules must
        # still catch empty actor, decreasing ts, extra fields, bool seq.
        def forge(records):
            prev, out = "0" * 64, []
            for r in records:
                r = dict(r, prev=prev)
                r["hash"] = hashlib.sha256(
                    json.dumps(r, sort_keys=True).encode()).hexdigest()
                prev, out = r["hash"], out + [r]
            return out
        c = ch09.TodoChain(["a", "b"], created_at=0.0)
        bad = forge([{"seq": 0, "step": "a", "actor": "", "ts": 100.0,
                      "extra": "approved"},
                     {"seq": True, "step": "b", "actor": "x", "ts": 1.0}])
        ok, problems = c.verify(bad)
        self.assertFalse(ok)
        self.assertGreaterEqual(len(problems), 3)

    def test_verify_hostile_import_never_crashes(self):
        c = ch09.TodoChain(["a"])
        for records in (["nope"], [None], [{"seq": "0"}], "nope", 42):
            ok, problems = c.verify(records)
            self.assertFalse(ok, records)
            self.assertTrue(problems)

    def test_require_complete_catches_truncation(self):
        c = ch09.TodoChain(["a", "b", "c"])
        c.advance("a", "x", ts=1.0)
        self.assertEqual(c.verify(), (True, []))  # integrity, not completeness
        ok, problems = c.verify(require_complete=True)
        self.assertFalse(ok)
        self.assertIn("incomplete", problems[0])

    def test_starvation_bad_clock_alerts_instead_of_silence(self):
        c = ch09.TodoChain(["a"], quiet_window_seconds=600, created_at=100.0)
        self.assertIsNotNone(c.starvation_alert(now=float("nan")))
        self.assertIn("clock", c.starvation_alert(now=1.0))

    def test_concurrent_advance_exactly_one_wins(self):
        c = ch09.TodoChain(["a", "b", "c"])
        barrier = threading.Barrier(16)

        def adv():
            barrier.wait()
            try:
                c.advance("a", "x", ts=1.0)
            except ValueError:
                pass
        threads = [threading.Thread(target=adv) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(c.records), 1)
        self.assertEqual(c.verify(), (True, []))


LEAKS = [
    "GET /cb?token=live-secret-1 HTTP/1.1",
    "refresh_token=live-secret-2&x=1",
    "client_secret=live-secret-3",
    "auth_token=live-secret-4",
    "session_id=live-secret-5",
    "aws_secret_access_key=live-secret-6",
    "private_key=live-secret-7",
    '{"token": 12345678}',
    "{'token': 'live-secret-8'}",
    '{"client_secret": "live-secret-9"}',
    '{"authToken": "live-secret-10"}',
    "X-Auth-Token: live-secret-11",
    "Api-Key: live-secret-12",
    "X-ApiKey: live-secret-13",
    "token: live-secret-14",
    "Basic dXNlcjpwYXNzd29yZA==",
    "https://user:live-secret-15@example.com/",
    "-----BEGIN PRIVATE KEY-----\nMIIlive-secret-16\n"
    "-----END PRIVATE KEY-----",
    "Bearer abc~live-secret-17",
    "password%3Dlive-secret-18",
    "pass\u200bword=live-secret-19",
    '{"password": "a\\"live-secret-20"}',
    "otp=654321",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.live-signature-21",
    "password&#61;live-secret-22",
    '{"pass\\u0077ord": "live-secret-23"}',
    "<user><password>live-secret-24</password></user>",
    'Content-Disposition: form-data; name="password"\r\n\r\n'
    "live-secret-25\r\n--boundary",
    "password%253Dlive-secret-26",  # double percent-encoding
]


class Ch10Recorder(unittest.TestCase):
    def test_redaction_leak_corpus(self):
        for text in LEAKS:
            out = ch10.redact(text)
            self.assertNotIn("live-secret", out, text)
            self.assertNotIn("12345678", out, text)
            self.assertNotIn("654321", out, text)
            self.assertNotIn("dXNlcjpwYXNzd29yZA", out, text)
            self.assertFalse(ch10.contains_credential(out), text)
            self.assertEqual(ch10.redact(out), out, text)  # idempotent

    def test_redacted_text_is_not_flagged(self):
        for text in ("Authorization: [REDACTED]", "password=[REDACTED]",
                     '{"token":"[REDACTED]"}', "token:[REDACTED]"):
            self.assertFalse(ch10.contains_credential(text), text)

    def test_benign_text_unchanged(self):
        text = "GET /search?q=hello+world HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.assertEqual(ch10.redact(text), text)
        self.assertFalse(ch10.contains_credential(text))

    def test_redact_wrong_type_clear_error(self):
        with self.assertRaises(TypeError):
            ch10.redact(None)
        with self.assertRaises(TypeError):
            ch10.contains_credential(b"password=x")

    def test_record_validates_ts_and_accepts_bytes_like(self):
        r = ch10.WitnessRecorder()
        rec = r.record(bytearray(b"GET /"), memoryview(b"200 OK"), ts=1.0)
        self.assertEqual(rec["request"], "GET /")
        for ts in (float("nan"), float("inf"), "1", None, 0.5):
            with self.assertRaises((TypeError, ValueError), msg=repr(ts)):
                r.record("GET /", "200", ts=ts)

    def test_record_oversize_rejected(self):
        r = ch10.WitnessRecorder()
        with self.assertRaises(ValueError):
            r.record("x" * (ch10.MAX_TEXT_CHARS + 1), "200", ts=1.0)

    def test_returned_record_and_records_are_copies(self):
        r = ch10.WitnessRecorder()
        rec = r.record("GET /", "200 OK", ts=1.0)
        rec["response"] = "edited"
        r.records.clear()
        self.assertEqual(r.verify(), (True, []))
        self.assertEqual(len(r.records), 1)

    def test_verify_negative_seq_forgery_rejected(self):
        r = ch10.WitnessRecorder()
        forged = {"seq": -1, "ts": 1.0, "request": "GET /",
                  "response": "200", "prev": "0" * 64,
                  "witness": witness_hash(b"GET /", b"200")}
        forged["chain"] = hashlib.sha256(
            json.dumps(forged, sort_keys=True).encode()).hexdigest()
        ok, problems = r.verify([forged])
        self.assertFalse(ok)
        self.assertTrue(problems)

    def test_verify_hostile_import_never_crashes(self):
        r = ch10.WitnessRecorder()
        for records in ([{"seq": 0}], ["nope"], [{"seq": "0"}],
                        [{"seq": 0.5}], "nope", 42, [None]):
            ok, problems = r.verify(records)
            self.assertFalse(ok, records)
            self.assertTrue(problems)

    def test_gaps_huge_seq_does_not_allocate(self):
        with self.assertRaises(ValueError):
            ch10.WitnessRecorder.gaps([{"seq": 10 ** 9}])
        r = ch10.WitnessRecorder()
        ok, problems = r.verify([{"seq": 10 ** 9}])
        self.assertFalse(ok)

    def test_verify_expected_count_catches_truncation(self):
        r = ch10.WitnessRecorder()
        for i in range(3):
            r.record(f"GET /{i}", "200", ts=float(i))
        self.assertEqual(r.verify(r.records[:1]), (True, []))
        ok, problems = r.verify(r.records[:1], expected_count=3)
        self.assertFalse(ok)
        self.assertTrue(any("expected 3" in p for p in problems))

    def test_verify_duplicate_seq_flagged(self):
        r = ch10.WitnessRecorder()
        r.record("GET /", "200", ts=1.0)
        ok, problems = r.verify([r.records[0], r.records[0]])
        self.assertFalse(ok)
        self.assertTrue(any("duplicate" in p for p in problems))

    def test_concurrent_record_unique_sequences(self):
        r = ch10.WitnessRecorder()
        barrier = threading.Barrier(16)
        threads = [threading.Thread(
            target=lambda: (barrier.wait(),
                            r.record("GET /", "200", ts=1.0)))
            for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(x["seq"] for x in r.records), list(range(16)))
        self.assertEqual(r.verify(), (True, []))


class Ch11Binding(unittest.TestCase):
    def setUp(self):
        self.pairs = [(b"GET /a", b"200 OK"), (b"GET /b", b"403 Forbidden")]
        self.hashes = [witness_hash(r, s) for r, s in self.pairs]
        self.v = ch11.BindingVerifier()
        self.v.save("F-1", 1, "verified", self.hashes, title="Example")

    def test_version_type_tricks_rejected(self):
        for version in (float("nan"), float("inf"), 1.5, True, "2", 0, -1):
            with self.assertRaises((TypeError, ValueError),
                                   msg=repr(version)):
                self.v.save("F-1", version, "verified", self.hashes)
        self.assertEqual(self.v.findings["F-1"]["version"], 1)

    def test_traffic_hashes_validated_and_materialised_once(self):
        v = ch11.BindingVerifier()
        rec = v.save("F-9", 1, "verified", (h for h in self.hashes))
        self.assertTrue(v.verify_binding("F-9", self.pairs))
        self.assertEqual(rec["traffic"], sorted(self.hashes))
        for bad in ("a" * 64, ["not-a-hash"], [123], [H, H], [], None):
            with self.assertRaises((TypeError, ValueError), msg=repr(bad)):
                v.save("F-10", 1, "draft", bad)

    def test_returned_and_exported_records_are_copies(self):
        rec = self.v.save("F-2", 1, "verified", self.hashes, title="t")
        rec["strength"] = "draft"
        rec["traffic"].append(H)
        exported = self.v.export_bundle("F-2", KEY)
        exported["bundle"]["finding"]["traffic"].append(H2)
        self.v.findings["F-2"]["strength"] = "draft"
        stored = self.v.findings["F-2"]
        self.assertEqual(stored["strength"], "verified")
        self.assertNotIn(H, stored["traffic"])

    def test_title_is_bound(self):
        # Swapping the title of a verified finding must break the binding
        # check / export verification, not ride on the old traffic proof.
        exported = self.v.export_bundle("F-1", KEY)
        exported["bundle"]["finding"]["title"] = "Critical RCE"
        self.assertFalse(ch11.BindingVerifier.verify_export(exported, KEY))
        # Even a correctly re-signed bundle whose binding does not cover
        # its title is inconsistent and must not verify.
        from artex_defense.evidence import sign_bundle
        bundle = copy.deepcopy(exported["bundle"])
        forged = {"bundle": bundle, "signature": sign_bundle(bundle, KEY)}
        self.assertFalse(ch11.BindingVerifier.verify_export(forged, KEY))

    def test_export_refuses_wider_credential_shapes(self):
        for i, title in enumerate((
                "leak password=hunter2", "leak token=live-secret",
                "leak client_secret=live-secret",
                "-----BEGIN PRIVATE KEY----- x",
                "see https://user:live-secret@example.com/")):
            fid = f"F-c{i}"
            self.v.save(fid, 1, "claimed", self.hashes, title=title)
            with self.assertRaises(ValueError, msg=title):
                self.v.export_bundle(fid, KEY)

    def test_export_key_must_be_real_key(self):
        for key in (b"", b"short", "test-signing-key-0123", None):
            with self.assertRaises((TypeError, ValueError), msg=repr(key)):
                self.v.export_bundle("F-1", key)

    def test_verify_export_hostile_input_returns_false(self):
        for exported in ({}, None, "x", {"bundle": {}, "signature": "x"},
                         {"bundle": {"finding": {}}, "signature": 7}):
            self.assertFalse(
                ch11.BindingVerifier.verify_export(exported, KEY), exported)
        self.assertFalse(ch11.BindingVerifier.verify_export(
            self.v.export_bundle("F-1", KEY), b"short"))

    def test_concurrent_downgrade_never_lands(self):
        barrier = threading.Barrier(16)

        def downgrade(i):
            barrier.wait()
            try:
                self.v.save("F-1", 2 + i, "claimed", self.hashes)
            except ValueError:
                pass
        threads = [threading.Thread(target=downgrade, args=(i,))
                   for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.v.findings["F-1"]["strength"], "verified")

    def test_unknown_finding_clear_error_and_str_pairs(self):
        with self.assertRaises(KeyError) as ctx:
            self.v.verify_binding("F-nope", self.pairs)
        self.assertIn("F-nope", str(ctx.exception))
        self.assertTrue(self.v.verify_binding(
            "F-1", [("GET /a", "200 OK"), ("GET /b", "403 Forbidden")]))
        with self.assertRaises((TypeError, ValueError)):
            self.v.verify_binding("F-1", [("only-one",)])


class Ch12PoE(unittest.TestCase):
    def claimed(self):
        m = ch12.PoEStateMachine("F-1")
        m.transition("claimed", "agent1", ts=1.0, claim="observed X",
                     witness=H)
        return m

    def test_claimant_cannot_assert_someone_else_verified(self):
        m = self.claimed()
        with self.assertRaises(ch12.IllegalTransition):
            m.transition("verified", "agent1", ts=2.0, witness=H,
                         verifier_id="reviewer1")
        self.assertFalse(m.is_proven)

    def test_verifier_spelling_variant_is_still_claimant(self):
        m = self.claimed()
        with self.assertRaises(ch12.IllegalTransition):
            m.transition("verified", "AGENT1 ", ts=2.0, witness=H,
                         verifier_id="AGENT1 ")

    def test_verified_witness_must_match_claimed_witness(self):
        m = self.claimed()
        with self.assertRaises(ch12.IllegalTransition):
            m.transition("verified", "reviewer1", ts=2.0, witness=H2,
                         verifier_id="reviewer1")
        self.assertEqual(m.state, "claimed")

    def test_blank_actor_claim_and_bad_ts_rejected(self):
        m = ch12.PoEStateMachine("F-1")
        for kwargs in ({"actor": "", "claim": "c", "witness": H},
                       {"actor": "a", "claim": "  ", "witness": H},
                       {"actor": None, "claim": "c", "witness": H},
                       {"actor": "a", "claim": "c", "witness": H,
                        "ts": float("nan")}):
            actor = kwargs.pop("actor")
            with self.assertRaises(ch12.IllegalTransition, msg=str(kwargs)):
                m.transition("claimed", actor, **kwargs)
        self.assertEqual(m.state, "unverified")

    def test_state_cannot_be_set_directly(self):
        m = ch12.PoEStateMachine("F-1")
        with self.assertRaises(AttributeError):
            m.state = "verified"
        self.assertFalse(m.is_proven)
        m.audit.records.clear()  # snapshot: internal log untouched
        m.transition("claimed", "a", ts=1.0, claim="c", witness=H)
        self.assertEqual(len(m.audit.records), 1)

    def test_witness_case_tolerant_junk_rejected(self):
        m = ch12.PoEStateMachine("F-1")
        m.transition("claimed", "a", ts=1.0, claim="c", witness=H.upper())
        m.transition("verified", "r", ts=2.0, witness=H, verifier_id="r")
        self.assertTrue(m.is_proven)
        m2 = ch12.PoEStateMachine("F-2")
        with self.assertRaises(ch12.IllegalTransition):
            m2.transition("claimed", "a", claim="c", witness=H + "x")

    def test_audit_binds_claim_and_witness(self):
        m = self.claimed()
        detail = m.audit.records[0]["detail"]
        self.assertEqual(detail["witness"], H)
        self.assertIn("claim_hash", detail)
        self.assertNotIn("observed X", json.dumps(detail))

    def test_backdated_transition_rejected(self):
        m = self.claimed()
        with self.assertRaises(ch12.IllegalTransition):
            m.transition("verified", "r", ts=0.5, witness=H, verifier_id="r")

    def test_concurrent_claim_exactly_one_wins(self):
        m = ch12.PoEStateMachine("F-1")
        barrier = threading.Barrier(16)

        def claim():
            barrier.wait()
            try:
                m.transition("claimed", "a", ts=1.0, claim="c", witness=H)
            except ch12.IllegalTransition:
                pass
        threads = [threading.Thread(target=claim) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(m.state, "claimed")
        self.assertEqual(len(m.audit.records), 1)

    def test_illegal_transition_names_next_legal_state(self):
        m = ch12.PoEStateMachine("F-1")
        with self.assertRaises(ch12.IllegalTransition) as ctx:
            m.transition("verified", "r", witness=H, verifier_id="r")
        self.assertIn("claimed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
