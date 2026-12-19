"""Adversarial review round 1, batch A: chapters 01-06.

Each test here was written against the pre-fix code first and failed
there: it proves a bypass, a fail-open path, a crash on hostile input,
or a usability trap.  See the chapter READMEs for the resulting rules.
"""
import importlib.util
import itertools
import math
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def load(folder, module):
    path = os.path.join(ROOT, folder, module + ".py")
    spec = importlib.util.spec_from_file_location(
        "adv_" + folder.replace("-", "_") + "_" + module, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ch01 = load("ch01-dual-graph", "graph_integrity")
ch02 = load("ch02-anchor-linked-findings", "anchor_validator")
ch03 = load("ch03-coverage-ledger", "coverage_ledger")
ch04 = load("ch04-scope-boundary", "scope_gate")
ch05 = load("ch05-plan-execute-loop", "event_loop_safety")
ch06 = load("ch06-intent-ticket", "intent_ticket")

from artex_defense.audit import AuditLog          # noqa: E402
from artex_defense.evidence import sign_bundle    # noqa: E402
from artex_defense.scope import Scope             # noqa: E402

NOW = 1_700_000_000
KEY = b"test-signing-key-0123456789"
W1 = ch02.make_witness(b"GET /admin", b"200 OK")


def finding(fid="F-1", asset="web-1", witness=W1, title="Admin exposed",
            severity="high"):
    return ch02.Finding(fid, asset, witness, title, severity)


def make_gate(expires_at=None, allowed_tools=None, hosts=None):
    scope = Scope(hosts=hosts or ["*.example.com", "example.com"],
                  networks=["10.0.0.0/8"], expires_at=expires_at)
    audit = AuditLog()
    return ch04.ScopeGate(scope, audit, allowed_tools=allowed_tools), audit


class Ch01GraphIntegrity(unittest.TestCase):
    def test_string_node_collection_is_not_a_set_of_characters(self):
        # "web" iterated as {'w','e','b'} made an unauthorized-looking
        # input pass clean against single-letter authorized nodes.
        with self.assertRaises(ValueError):
            ch01.check_graph_integrity(["w", "e", "b"], [], "web", [])
        with self.assertRaises(ValueError):
            ch01.check_graph_integrity("web", [], ["web"], [])

    def test_non_string_and_whitespace_node_ids_refused_clearly(self):
        for bad in ([1, 2], [None], ["  "], [" web"], ["web\nforged"]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ch01.check_graph_integrity(bad, [], [], [])
        with self.assertRaises(ValueError):  # None collection: no TypeError
            ch01.check_graph_integrity(None, [], [], [])

    def test_string_edge_is_not_a_pair(self):
        with self.assertRaises(ValueError):
            ch01.check_graph_integrity(["a", "b"], [], ["a", "b"], ["ab"])

    def test_malformed_findings_refused_not_attribute_error(self):
        for bad in ({"id": "F-1", "asset_id": "a"}, ["F-1"], [None],
                    [{"id": 1, "asset_id": "a"}],
                    [{"id": "F-1", "asset_id": 1}]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ch01.check_graph_integrity(["a"], [], ["a"], [], bad)

    def test_authorized_edge_to_unknown_node_is_flagged(self):
        # An approved edge into a node missing from the authorized graph
        # means the authorization record itself is inconsistent.
        report = ch01.check_graph_integrity(
            ["a"], [("a", "ghost")], ["a"], [])
        self.assertFalse(report.ok)
        self.assertIn("authorized_edge_unknown_endpoint", report.kinds())

    def test_unicode_normalization_forms_are_the_same_asset(self):
        composed = "caf\u00e9-1"
        decomposed = "cafe\u0301-1"
        report = ch01.check_graph_integrity([composed], [], [decomposed], [])
        self.assertTrue(report.ok, report.violations)

    def test_report_lists_cannot_be_mutated_to_hide_violations(self):
        report = ch01.check_graph_integrity(["a"], [], ["evil"], [])
        self.assertFalse(report.ok)
        report.violations.clear()
        report.unexplored_authorized.append("a")
        self.assertFalse(report.ok)
        self.assertEqual(len(report.violations), 1)


class Ch02AnchorValidator(unittest.TestCase):
    def setUp(self):
        self.validator = ch02.AnchorValidator(["web-1", "api-1"], KEY)

    def test_witness_with_trailing_newline_is_not_a_digest(self):
        # re "$" matches before a trailing newline: the same observation
        # with "\n" appended was a *different* anchor, defeating the
        # duplicate-anchor check.
        accepted, rejected = self.validator.validate(
            [finding("F-1"), finding("F-2", witness=W1 + "\n")])
        self.assertEqual([f.finding_id for f in accepted], ["F-1"])
        self.assertEqual(len(rejected), 1)
        self.assertIn("witness", rejected[0].reason)

    def test_whitespace_only_finding_id_rejected(self):
        _, rejected = self.validator.validate([finding(fid="   ")])
        self.assertEqual(len(rejected), 1)

    def test_severity_case_is_normalized_not_rejected(self):
        accepted, rejected = self.validator.validate(
            [finding(severity="High")])
        self.assertEqual(rejected, [])
        self.assertEqual(accepted[0].severity, "high")

    def test_malformed_findings_rejected_not_crash(self):
        accepted, rejected = self.validator.validate(
            [None, {"finding_id": "F-9"}, finding(title=123),
             finding(asset=123)])
        self.assertEqual(accepted, [])
        self.assertEqual(len(rejected), 4)

    def test_known_asset_ids_string_is_not_characters(self):
        with self.assertRaises(ValueError):
            ch02.AnchorValidator("web-1", KEY)

    def test_known_assets_cannot_be_widened_after_construction(self):
        with self.assertRaises((AttributeError, TypeError)):
            self.validator.known_asset_ids.add("evil-1")
        _, rejected = self.validator.validate([finding(asset="evil-1")])
        self.assertEqual(len(rejected), 1)

    def test_key_must_be_bytes_and_is_copied(self):
        with self.assertRaises(ValueError):
            ch02.AnchorValidator(["web-1"], "a-string-key")
        key = bytearray(KEY)
        validator = ch02.AnchorValidator(["web-1"], key)
        bundle = validator.export_signed_bundle([finding()])
        key[:] = b"x" * len(key)          # mutate caller's buffer
        self.assertTrue(validator.verify_export(bundle))

    def test_make_witness_rejects_str_with_guidance(self):
        with self.assertRaises(TypeError) as ctx:
            ch02.make_witness("GET /", "200 OK")
        self.assertIn("encode", str(ctx.exception))

    def test_empty_export_refused(self):
        # A signed bundle of zero findings looks like a complete clean
        # report; refuse to mint one.
        with self.assertRaises(ValueError):
            self.validator.export_signed_bundle([])

    def test_verify_export_never_crashes_on_hostile_bundle(self):
        bundle = self.validator.export_signed_bundle([finding()])
        for bad in ({**bundle, "signature": 123},
                    {**bundle, "signature": None},
                    {"version": 1, "findings": "x", "signature": "y"},
                    [], None, "bundle"):
            self.assertFalse(self.validator.verify_export(bad), repr(bad))

    def test_verify_export_rejects_unknown_version_and_extra_fields(self):
        body = {"version": 999,
                "findings": [finding().as_dict()], "admin": True}
        bundle = {**body, "signature": sign_bundle(body, KEY)}
        self.assertFalse(self.validator.verify_export(bundle))
        body = {"findings": [finding().as_dict()]}   # no version at all
        bundle = {**body, "signature": sign_bundle(body, KEY)}
        self.assertFalse(self.validator.verify_export(bundle))


class Ch03CoverageLedger(unittest.TestCase):
    def test_nan_claim_is_not_honest(self):
        ledger = ch03.CoverageLedger(["a", "b"])
        with self.assertRaises(ValueError):
            ledger.audit_claim(float("nan"))
        with self.assertRaises(ValueError):
            ledger.audit_claim(float("inf"))
        with self.assertRaises(ValueError):
            ledger.audit_claim(150)
        with self.assertRaises(ValueError):
            ledger.audit_claim(-5)
        with self.assertRaises(ValueError):   # negative tolerance
            ledger.audit_claim(0, tolerance=-100)

    def test_string_mandatory_classes_is_not_characters(self):
        with self.assertRaises(ValueError):
            ch03.CoverageLedger("auth")
        for bad in ([""], ["  "], ["a", " a"], [1], [None]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ch03.CoverageLedger(bad)

    def test_non_string_evidence_refused_clearly(self):
        ledger = ch03.CoverageLedger(["a"])
        with self.assertRaises(ValueError):
            ledger.record("a", "verified", evidence_ref=123)
        self.assertEqual(ledger.status("a"), "not_started")

    def test_verified_class_cannot_be_quietly_unclosed_by_record(self):
        ledger = ch03.CoverageLedger(["a", "b"])
        ledger.record("a", "verified", evidence_ref="bundle:F-1")
        for status in ("not_started", "reported", "not_applicable"):
            with self.assertRaises(ValueError, msg=status):
                ledger.record("a", status, justification="x",
                              approved_by="lead")
        self.assertTrue(ledger.is_closed("a"))
        ledger.invalidate("a", "evidence withdrawn")   # sanctioned path
        self.assertFalse(ledger.is_closed("a"))

    def test_invalidate_only_reopens_verified_classes(self):
        ledger = ch03.CoverageLedger(["a", "b"])
        with self.assertRaises(ValueError):
            ledger.invalidate("a", "never started")
        ledger.record("b", "not_applicable", justification="n/a",
                      approved_by="lead")
        with self.assertRaises(ValueError):
            ledger.invalidate("b", "not evidence-based")
        # Neither attempt fabricated a "reported" class or moved the
        # denominator.
        summary = ledger.summary()
        self.assertEqual(summary.reported_unverified, 0)
        self.assertEqual(summary.denominator, 1)

    def test_history_cannot_be_forged_by_mutating_returned_list(self):
        ledger = ch03.CoverageLedger(["a"])
        ledger.record("a", "reported")
        ledger.history.clear()
        ledger.history.append({"class": "a", "to": "verified"})
        self.assertEqual(len(ledger.history), 1)
        self.assertEqual(ledger.history[0]["to"], "reported")

    def test_status_case_normalized_and_evidence_readable(self):
        ledger = ch03.CoverageLedger(["a"])
        ledger.record("a", "Verified", evidence_ref="bundle:F-1")
        self.assertTrue(ledger.is_closed("a"))
        self.assertEqual(ledger.evidence("a"), "bundle:F-1")


class Ch04ScopeGate(unittest.TestCase):
    def test_bare_target_userinfo_smuggling_denied(self):
        gate, _ = make_gate()
        calls = []
        for target in ("api.example.com:80@evil.test",
                       "api.example.com@evil.test",
                       "*.example.com", "https://*.example.com/",
                       "https://api..example.com/",
                       "https://api_example.com/",
                       "https://api.example.com:99999/",
                       "https://api.example.com:badport/",
                       " https://api.example.com/ ",
                       "https://api.example.com\\@evil.test/",
                       "https://@api.example.com/"):
            decision = gate.dispatch(
                "fetch", target, lambda t: calls.append(t), now=NOW)
            self.assertFalse(decision.allowed, target)
        self.assertEqual(calls, [])

    def test_nan_clock_does_not_bypass_expiry(self):
        gate, _ = make_gate(expires_at=NOW - 1)
        calls = []
        with self.assertRaises(ValueError):
            gate.dispatch("fetch", "https://api.example.com/",
                          lambda t: calls.append(t), now=float("nan"))
        self.assertEqual(calls, [])
        with self.assertRaises(ValueError):
            gate.dispatch("fetch", "https://api.example.com/",
                          lambda t: calls.append(t), now="soon")

    def test_allowed_tools_string_is_not_characters(self):
        with self.assertRaises(ValueError):
            make_gate(allowed_tools="fetch")

    def test_relative_redirects_followed_inside_scope(self):
        gate, _ = make_gate()
        pages = {"https://api.example.com/start": (302, "/next", None),
                 "https://api.example.com/next": (200, None, "done")}
        fetched = []

        def fetch(url):
            fetched.append(url)
            return pages[url]

        decision = gate.dispatch_with_redirects(
            "fetch", "https://api.example.com/start", fetch, now=NOW)
        self.assertTrue(decision.allowed, decision.reason)
        self.assertEqual(decision.result, (200, "done"))
        self.assertEqual(fetched, list(pages))

    def test_protocol_relative_redirect_to_evil_never_fetched(self):
        gate, _ = make_gate()
        fetched = []

        def fetch(url):
            fetched.append(url)
            return 302, "//evil.test/steal", None

        decision = gate.dispatch_with_redirects(
            "fetch", "https://api.example.com/start", fetch, now=NOW)
        self.assertFalse(decision.allowed)
        self.assertEqual(fetched, ["https://api.example.com/start"])

    def test_redirect_parameters_validated(self):
        gate, _ = make_gate()
        for bad in (-1, 1.5, True, "3"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                gate.dispatch_with_redirects(
                    "fetch", "https://api.example.com/",
                    lambda u: (200, None, b""), now=NOW, max_redirects=bad)

    def test_malformed_fetch_result_is_clear_error_not_crash(self):
        gate, _ = make_gate()
        with self.assertRaises((TypeError, ValueError)):
            gate.dispatch_with_redirects(
                "fetch", "https://api.example.com/",
                lambda u: ("302", "/x", b""), now=NOW)

    def test_ipv4_mapped_ipv6_checked_against_ipv4_networks(self):
        gate, _ = make_gate()
        decision = gate.dispatch("probe", "http://[::ffff:10.0.0.1]/",
                                 lambda t: "ok", now=NOW)
        self.assertTrue(decision.allowed, decision.reason)
        decision = gate.dispatch("probe", "[::ffff:10.0.0.1]:8080",
                                 lambda t: "ok", now=NOW)
        self.assertTrue(decision.allowed, decision.reason)

    def test_idn_host_matches_punycode_scope(self):
        gate, _ = make_gate(hosts=["xn--bcher-kva.example.com"])
        decision = gate.dispatch(
            "fetch", "https://bücher.example.com/", lambda t: "ok", now=NOW)
        self.assertTrue(decision.allowed, decision.reason)

    def test_handler_failure_is_audited_and_reraised(self):
        gate, audit = make_gate()

        def boom(target):
            raise RuntimeError("handler exploded")

        with self.assertRaises(RuntimeError):
            gate.dispatch("fetch", "https://api.example.com/", boom, now=NOW)
        actions = [r["action"] for r in audit.records]
        self.assertEqual(actions, ["allow", "error"])
        self.assertEqual(audit.verify(), (True, None))

    def test_decision_cannot_be_flipped_by_caller(self):
        gate, _ = make_gate()
        decision = gate.dispatch("fetch", "https://evil.test/",
                                 lambda t: "ran", now=NOW)
        with self.assertRaises(Exception):
            decision.allowed = True


class Ch05EventLoopSafety(unittest.TestCase):
    def test_duplicate_events_are_not_reprocessed(self):
        handled = []
        loop = ch05.SafeEventLoop(no_progress_limit=99)
        result = loop.run(
            [ch05.Event(0, "pay"), ch05.Event(0, "pay"),
             ch05.Event(1, "pay")],
            lambda e: handled.append(e.seq) or True)
        self.assertEqual(handled, [0, 1])       # seq 0 handled once
        self.assertEqual(result.duplicates, [0])
        self.assertEqual(result.processed, 2)

    def test_infinite_duplicate_stream_still_terminates(self):
        loop = ch05.SafeEventLoop(max_iterations=5, max_wakeups=1000)
        result = loop.run(
            (ch05.Event(0, "pay") for _ in itertools.count()),
            lambda e: True)
        self.assertEqual(result.stop_reason, "max_iterations")
        self.assertEqual(result.processed, 1)

    def test_max_iterations_does_not_consume_one_extra_event(self):
        pulled = []

        def gen():
            for i in itertools.count():
                pulled.append(i)
                yield ch05.Event(i, "tick")

        result = ch05.SafeEventLoop(max_iterations=3).run(gen(),
                                                          lambda e: True)
        self.assertEqual(result.processed, 3)
        self.assertEqual(pulled, [0, 1, 2])     # event 3 not swallowed

    def test_limits_must_be_real_integers(self):
        for kwargs in ({"max_iterations": 2.5}, {"max_iterations": True},
                       {"max_wakeups": 0}, {"max_wakeups": -1},
                       {"no_progress_limit": 1.5},
                       {"expected_start": 0.0}, {"halt_on_gap": "yes"}):
            with self.assertRaises(ValueError, msg=repr(kwargs)):
                ch05.SafeEventLoop(**kwargs)
        with self.assertRaises(ValueError):
            ch05.WakeupBudget(1.5)

    def test_sequence_numbers_must_be_integers(self):
        tracker = ch05.SequenceTracker()
        for bad in (0.5, True, "0", None, float("nan")):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tracker.observe(bad)
        self.assertEqual(tracker.observe(0), "ok")   # tracker unpoisoned
        with self.assertRaises(ValueError):
            ch05.Event("0", "tick")

    def test_nan_progress_token_is_no_progress(self):
        loop = ch05.SafeEventLoop(max_iterations=100, no_progress_limit=2)
        result = loop.run([ch05.Event(i, "tick") for i in range(10)],
                          lambda e: float("nan"))
        self.assertEqual(result.stop_reason, "no_progress")

    def test_uncomparable_progress_token_does_not_crash_loop(self):
        class Bad:
            def __eq__(self, other):
                raise RuntimeError("eq boom")
            __hash__ = object.__hash__

        loop = ch05.SafeEventLoop(no_progress_limit=2)
        result = loop.run([ch05.Event(i, "tick") for i in range(5)],
                          lambda e: Bad())
        self.assertEqual(result.stop_reason, "no_progress")

    def test_tracker_lists_cannot_be_forged(self):
        tracker = ch05.SequenceTracker()
        tracker.observe(3)
        tracker.gaps.clear()
        self.assertEqual(tracker.gaps, [(0, 3)])


class Ch06IntentTicket(unittest.TestCase):
    def setUp(self):
        self.store = ch06.TicketStore()
        self.store.create_ticket("T-1", "Verify finding")

    def tearDown(self):
        self.store.close()

    def test_non_finite_lease_or_clock_refused(self):
        # lease=inf / now=nan claimed the ticket forever: the lease
        # could never expire, be reclaimed, or be recovered.
        for lease, now in ((math.inf, NOW), (math.nan, NOW),
                           (60, math.nan), (60, math.inf),
                           (1e308, 1e308), (True, NOW), ("60", NOW)):
            with self.assertRaises(ValueError, msg=f"{lease} {now}"):
                self.store.claim("T-1", "agent-a", lease, now=now)
        claim = self.store.claim("T-1", "agent-a", 60, now=NOW)
        self.assertIsNotNone(claim)             # ticket still claimable

    def test_empty_owner_or_ticket_fields_refused(self):
        for owner in ("", "   ", None, 123):
            with self.assertRaises(ValueError, msg=repr(owner)):
                self.store.claim("T-1", owner, 60, now=NOW)
        for ticket_id, title in (("", "x"), ("  ", "x"), ("T-2", ""),
                                 ("T-2", None), (123, "x")):
            with self.assertRaises(ValueError, msg=repr((ticket_id, title))):
                self.store.create_ticket(ticket_id, title)

    def test_duplicate_ticket_is_clear_value_error(self):
        with self.assertRaises(ValueError) as ctx:
            self.store.create_ticket("T-1", "again")
        self.assertIn("already exists", str(ctx.exception))

    def test_release_after_lease_expiry_rejected(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=NOW)
        self.assertFalse(self.store.release(claim, now=NOW + 3600))
        # Ticket is recoverable through the normal expiry path instead.
        self.assertEqual(self.store.recover_expired(now=NOW + 3600), ["T-1"])

    def test_heartbeat_never_shortens_lease(self):
        claim = self.store.claim("T-1", "agent-a", 3600, now=NOW)
        self.assertTrue(self.store.heartbeat(claim, 1, now=NOW + 10))
        self.assertEqual(self.store.get("T-1")["lease_expires_at"],
                         NOW + 3600)

    def test_complete_requires_a_real_result(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=NOW)
        for bad in (None, 12345, b"bytes", ""):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.complete(claim, bad, now=NOW + 1)
        self.assertTrue(self.store.complete(claim, "done", now=NOW + 1))

    def test_forged_claim_field_types_rejected(self):
        claim = self.store.claim("T-1", "agent-a", 60, now=NOW)
        # float token 1.0 == 1 in SQLite; type confusion must not write.
        with self.assertRaises(ValueError):
            forged = ch06.Claim("T-1", "agent-a",
                                float(claim.fencing_token),
                                claim.lease_expires_at)
            self.store.complete(forged, "forged", now=NOW + 1)

    def test_use_after_close_is_clear_and_context_manager_works(self):
        with ch06.TicketStore() as store:
            store.create_ticket("T-9", "x")
        with self.assertRaises(RuntimeError):
            store.get("T-9")
        store.close()                            # double close is fine

    def test_recover_expired_rejects_nan_clock(self):
        with self.assertRaises(ValueError):
            self.store.recover_expired(now=float("nan"))


if __name__ == "__main__":
    unittest.main()
