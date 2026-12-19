"""Adversarial review round 2, batch A: chapters 01-06.

Fresh angles over round 1: composition between modules, misuse by a
well-meaning engineer (wrong order, reuse across runs, defaults traps),
documentation-vs-behaviour mismatch, README experiment accuracy, UI
verdict correctness, and error-message actionability.  Bug tests were
written against the pre-fix code first and failed there; pin tests lock
in behaviour the READMEs now state explicitly.
"""
import importlib.util
import os
import sys
import unicodedata
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def load(folder, module):
    path = os.path.join(ROOT, folder, module + ".py")
    spec = importlib.util.spec_from_file_location(
        "adv2_" + folder.replace("-", "_") + "_" + module, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ch01 = load("ch01-dual-graph", "graph_integrity")
ch02 = load("ch02-anchor-linked-findings", "anchor_validator")
ch03 = load("ch03-coverage-ledger", "coverage_ledger")
ch04 = load("ch04-scope-boundary", "scope_gate")
ch05 = load("ch05-plan-execute-loop", "event_loop_safety")
ch06 = load("ch06-intent-ticket", "intent_ticket")

from artex_defense.scope import Scope              # noqa: E402
from artex_defense.ui.demos_ch01_08 import DEMOS   # noqa: E402

KEY = b"test-signing-key-0123456789abcdef"
W1 = ch02.make_witness(b"GET /admin", b"200 OK")
NFD = unicodedata.normalize("NFD", "café-1")
NFC = unicodedata.normalize("NFC", "café-1")
NOW = 1_700_000_000


def demo(cid):
    return next(d for d in DEMOS if d["id"] == cid)


def run_demo(cid, **changes):
    form = {f["name"]: f.get("default", "") for f in demo(cid)["fields"]}
    form.update(changes)
    return demo(cid)["run"](form)


class CompositionNfcIds(unittest.TestCase):
    """Ch.1 NFC-normalizes ids; the other chapters must agree, or the
    same asset id copied between modules (e.g. from a file that stores
    decomposed Unicode) is authorized in one and unknown in the next."""

    def test_ch02_known_asset_matches_nfc_finding(self):
        v = ch02.AnchorValidator([NFD], KEY)
        accepted, rejected = v.validate(
            [ch02.Finding("F-1", NFC, W1, "t", "high")])
        self.assertEqual(rejected, [])
        self.assertEqual(len(accepted), 1)

    def test_ch02_duplicate_anchor_across_unicode_forms(self):
        v = ch02.AnchorValidator([NFC], KEY)
        _, rejected = v.validate([
            ch02.Finding("F-1", NFC, W1, "t", "high"),
            ch02.Finding("F-2", NFD, W1, "t", "high")])
        self.assertEqual(len(rejected), 1)
        self.assertIn("duplicate anchor", rejected[0].reason)

    def test_ch03_class_name_matches_across_unicode_forms(self):
        ledger = ch03.CoverageLedger([NFD])
        self.assertEqual(ledger.record(NFC, "reported"), "reported")
        self.assertEqual(ledger.status(NFD), "reported")

    def test_ch06_ticket_id_matches_across_unicode_forms(self):
        store = ch06.TicketStore()
        try:
            store.create_ticket(NFD, "check")
            self.assertIsNotNone(store.get(NFC))
            self.assertIsNotNone(store.claim(NFC, "worker", 60, now=0))
        finally:
            store.close()

    def test_pipeline_ch01_then_ch02_then_ch03(self):
        report = ch01.check_graph_integrity(
            [NFD], [], [NFC], [], [{"id": "F-1", "asset_id": NFC}])
        self.assertTrue(report.ok)
        v = ch02.AnchorValidator([NFD], KEY)
        bundle = v.export_signed_bundle(
            [ch02.Finding("F-1", NFC, W1, "t", "high")])
        self.assertTrue(v.verify_export(bundle))
        ledger = ch03.CoverageLedger(["auth"])
        ledger.record("auth", "verified",
                      evidence_ref="bundle:" + bundle["signature"][:16])
        self.assertTrue(ledger.is_closed("auth"))


class FreeTextControlCharacters(unittest.TestCase):
    """Titles/evidence/results flow into reports and logs; a newline in
    one forges a second record line downstream (ch01/ch02 ids already
    refuse control characters -- free text must too)."""

    def test_ch02_title_with_newline_rejected(self):
        v = ch02.AnchorValidator(["web-1"], KEY)
        accepted, rejected = v.validate([ch02.Finding(
            "F-1", "web-1", W1, "ok\nFORGED: accepted", "high")])
        self.assertEqual(accepted, [])
        self.assertIn("title", rejected[0].reason)

    def test_ch03_evidence_and_approver_with_newline_refused(self):
        ledger = ch03.CoverageLedger(["a", "b"])
        with self.assertRaises(ValueError):
            ledger.record("a", "verified", evidence_ref="ev\nFORGED")
        with self.assertRaises(ValueError):
            ledger.record("b", "not_applicable", justification="n/a",
                          approved_by="boss\nFORGED")
        self.assertEqual(ledger.summary().closed, 0)
        self.assertEqual(ledger.summary().denominator, 2)

    def test_ch06_title_and_result_with_newline_refused(self):
        store = ch06.TicketStore()
        try:
            with self.assertRaises(ValueError):
                store.create_ticket("T-1", "check\nFORGED done")
            store.create_ticket("T-1", "check")
            claim = store.claim("T-1", "worker", 60, now=0)
            with self.assertRaises(ValueError):
                store.complete(claim, "done\nFORGED", now=1)
            self.assertEqual(store.get("T-1")["status"], "claimed")
        finally:
            store.close()


class Ch03LedgerMisuse(unittest.TestCase):
    def test_verified_evidence_cannot_be_swapped_by_rerecord(self):
        # Re-recording verified with different evidence quietly replaces
        # what a reviewer approved; reopening must go via invalidate().
        ledger = ch03.CoverageLedger(["a"])
        ledger.record("a", "verified", evidence_ref="bundle-1")
        with self.assertRaises(ValueError) as ctx:
            ledger.record("a", "verified", evidence_ref="bundle-2")
        self.assertIn("invalidate", str(ctx.exception))
        self.assertEqual(ledger.evidence("a"), "bundle-1")
        # Idempotent re-record with the same evidence stays allowed.
        self.assertEqual(
            ledger.record("a", "verified", evidence_ref="bundle-1"),
            "verified")

    def test_absurd_tolerance_cannot_wave_through_inflation(self):
        ledger = ch03.CoverageLedger(["a"])
        with self.assertRaises(ValueError):
            ledger.audit_claim(100, tolerance=1000)


class SharedScopeComposition(unittest.TestCase):
    def test_ip_literal_in_hosts_is_refused_with_direction(self):
        # Scope(hosts=["10.0.0.1"]) used to construct fine and then deny
        # every check ("ip not in authorized network"): the engineer
        # believes the host is authorized, nothing ever matches.
        with self.assertRaises(ValueError) as ctx:
            Scope(hosts=["10.0.0.1"])
        self.assertIn("networks", str(ctx.exception))

    def test_unicode_idn_pattern_matches_through_scope_gate(self):
        # Scope alone matched the Unicode name; the Ch.4 gate punycode-
        # encodes the target first, so the same authorization silently
        # stopped matching when composed with the gate.
        scope = Scope(hosts=["bücher.example.com"], expires_at=NOW + 60)
        self.assertTrue(scope.allows("bücher.example.com", now=NOW)[0])
        self.assertTrue(scope.allows("xn--bcher-kva.example.com",
                                     now=NOW)[0])
        gate = ch04.ScopeGate(scope)
        decision = gate.dispatch(
            "fetch", "https://bücher.example.com/", lambda t: "ok",
            now=NOW)
        self.assertTrue(decision.allowed, decision.reason)

    def test_zone_id_target_denied_by_scope_itself(self):
        # The gate refuses '%', but direct Scope users (Ch.15/21) got an
        # allow for a link-local address pinned to a local interface.
        scope = Scope(networks=["fe80::/10"])
        self.assertFalse(scope.allows("fe80::1%eth0")[0])

    def test_wildcard_matches_across_labels_as_documented(self):
        # Pin: fnmatch '*' crosses dots, so *.example.com authorizes
        # deep subdomains too.  The scope docstring/README now say so;
        # write exact hosts if that is not the authorization.
        scope = Scope(hosts=["*.example.com"])
        self.assertTrue(scope.allows("a.b.example.com")[0])
        self.assertFalse(scope.allows("example.com")[0])

    def test_expiry_boundary_is_documented_behaviour(self):
        # Pin: still allowed at exactly expires_at, denied after.
        # (Ch.6 leases differ: expired at the expiry instant.)
        scope = Scope(hosts=["a.example.com"], expires_at=100)
        self.assertTrue(scope.allows("a.example.com", now=100)[0])
        self.assertFalse(scope.allows("a.example.com", now=101)[0])


class Ch04RedirectMisuse(unittest.TestCase):
    def gate(self):
        return ch04.ScopeGate(Scope(hosts=["api.example.com"],
                                    expires_at=NOW + 3600))

    def test_https_to_http_downgrade_redirect_denied(self):
        fetched = []

        def fetch(url):
            fetched.append(url)
            if url.startswith("https://"):
                return 302, "http://api.example.com/b", None
            return 200, None, "body"

        decision = self.gate().dispatch_with_redirects(
            "fetch", "https://api.example.com/a", fetch, now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("downgrade", decision.reason)
        self.assertEqual(fetched, ["https://api.example.com/a"])

    def test_non_redirect_3xx_location_not_followed(self):
        # 304 Not Modified carries no redirect; following its Location
        # fetches a URL the server never told the client to fetch.
        fetched = []

        def fetch(url):
            fetched.append(url)
            if url.endswith("/a"):
                return 304, "https://api.example.com/b", None
            return 200, None, "body"

        decision = self.gate().dispatch_with_redirects(
            "fetch", "https://api.example.com/a", fetch, now=NOW)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.result, (304, None))
        self.assertEqual(fetched, ["https://api.example.com/a"])


class UiVerdictCorrectness(unittest.TestCase):
    def test_ch01_malformed_link_line_is_not_an_allow(self):
        # The garbage line was "ignored" and the verdict stayed Allow:
        # part of the input silently dropped from the check.
        outcome = run_demo(
            "ch01", explored="web\napi",
            explored_links="web -> api\npayments link garbage",
            findings="F-1 @ api")
        self.assertEqual(outcome["verdict"], "info")
        self.assertTrue(any("ignored" not in ln or "not in the form" in ln
                            for ln in outcome["lines"]))

    def test_ch02_malformed_finding_line_is_not_an_allow(self):
        good = demo("ch02")["fields"][1]["default"].split("\n")[0]
        outcome = run_demo("ch02",
                           findings=good + "\nMALFORMED LINE NO PIPES")
        self.assertEqual(outcome["verdict"], "info")

    def test_ch04_invalid_host_pattern_is_actionable_info(self):
        outcome = run_demo(
            "ch04", authorized_hosts="https://api.example.com")
        self.assertEqual(outcome["verdict"], "info")
        self.assertTrue(any("plain hostname pattern" in ln
                            for ln in outcome["lines"]))

    def test_ch04_relative_redirect_not_reported_uncontacted(self):
        outcome = run_demo("ch04", redirect_to="/next")
        self.assertEqual(outcome["verdict"], "allow")
        self.assertFalse(any("never contacted" in ln
                             for ln in outcome["lines"]))


class ReadmeExperiments(unittest.TestCase):
    """Every ch01-06 default and all 18 README experiments, run through
    the demo code; verdict must match the README's stated expectation."""

    def test_defaults_deny(self):
        for cid in ("ch01", "ch02", "ch03", "ch04", "ch05", "ch06"):
            with self.subTest(cid=cid):
                self.assertEqual(run_demo(cid)["verdict"], "deny")

    def test_ch01_experiments(self):
        self.assertEqual(run_demo(
            "ch01", explored="web\napi", explored_links="web -> api",
            findings="F-1 @ api\nF-2 @ web")["verdict"], "allow")
        out = run_demo("ch01",
                       explored_links="api -> web\napi -> payments")
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("api->web" in ln for ln in out["lines"]))
        out = run_demo("ch01", findings="F-1 @ db\nF-2 @ payments")
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("never explored" in ln for ln in out["lines"]))

    def test_ch02_experiments(self):
        lines = demo("ch02")["fields"][1]["default"].split("\n")
        self.assertEqual(run_demo("ch02", findings=lines[0])["verdict"],
                         "allow")
        out = run_demo("ch02", findings="\n".join(
            [lines[0], lines[1],
             lines[2].replace("payments.example.com", "www.example.com")]))
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("Accepted: F-3" in ln for ln in out["lines"]))
        out = run_demo("ch02", findings="\n".join(
            [lines[0].replace("GET /login -> 200", "none"),
             lines[1], lines[2]]))
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("Accepted: F-2" in ln for ln in out["lines"]))

    def test_ch03_experiments(self):
        statuses = demo("ch03")["fields"][1]["default"]
        self.assertEqual(run_demo("ch03", claimed="40")["verdict"],
                         "allow")
        out = run_demo("ch03", statuses=statuses.replace(
            "authorization | reported |", "authorization | verified |"))
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("40.0%" in ln for ln in out["lines"]))
        out = run_demo("ch03", statuses="\n".join(
            "cryptography | not_applicable | not used in this system |"
            if ln.startswith("cryptography") else ln
            for ln in statuses.split("\n")))
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("denominator" in ln for ln in out["lines"]))

    def test_ch04_experiments(self):
        self.assertEqual(run_demo("ch04", redirect_to="")["verdict"],
                         "allow")
        self.assertEqual(run_demo(
            "ch04", target="https://example.com.evil.test/",
            redirect_to="")["verdict"], "deny")
        self.assertEqual(run_demo("ch04", expiry="expired")["verdict"],
                         "deny")

    def test_ch05_experiments(self):
        self.assertEqual(run_demo(
            "ch05", sequences="0, 1, 2, 3, 4")["verdict"], "allow")
        out = run_demo("ch05", sequences="0, 1, 2, 3, 4",
                       progress="no progress")
        self.assertEqual(out["verdict"], "deny")
        self.assertTrue(any("no_progress" in ln for ln in out["lines"]))
        out = run_demo("ch05", halt_on_gap="no")
        self.assertEqual(out["verdict"], "info")
        self.assertTrue(any("incomplete picture" in ln
                            for ln in out["lines"]))

    def test_ch06_experiments(self):
        self.assertEqual(run_demo("ch06", delay_seconds="30")["verdict"],
                         "allow")
        self.assertEqual(run_demo("ch06", delay_seconds="60")["verdict"],
                         "deny")
        self.assertEqual(run_demo("ch06", lease_seconds="120")["verdict"],
                         "allow")


class ReuseAndDefaultsPins(unittest.TestCase):
    """Behaviour the READMEs/docstrings now state: defaults that do not
    protect you, and objects that are single-run."""

    def test_scope_without_expiry_never_expires(self):
        scope = Scope(hosts=["a.example.com"])   # expires_at=None default
        self.assertTrue(scope.allows("a.example.com", now=10**12)[0])

    def test_gate_without_tool_allowlist_allows_any_tool_name(self):
        gate = ch04.ScopeGate(Scope(hosts=["api.example.com"]))
        self.assertTrue(gate.dispatch(
            "anything", "https://api.example.com/", lambda t: 1,
            now=NOW).allowed)

    def test_loop_run_is_a_fresh_stream_each_time(self):
        loop = ch05.SafeEventLoop(halt_on_gap=True)
        first = loop.run([ch05.Event(i, "w") for i in range(3)],
                         lambda e: True)
        self.assertEqual(first.stop_reason, "completed")
        # A continuing stream (seq 3..) is a gap to a fresh run: pass
        # expected_start=3 for the next batch, or keep one run going.
        second = loop.run([ch05.Event(i, "w") for i in range(3, 6)],
                          lambda e: True)
        self.assertEqual(second.stop_reason, "sequence_gap")
        continued = ch05.SafeEventLoop(
            halt_on_gap=True, expected_start=3).run(
                [ch05.Event(i, "w") for i in range(3, 6)], lambda e: True)
        self.assertEqual(continued.stop_reason, "completed")

    def test_validator_has_no_memory_across_calls(self):
        # Re-validating/re-exporting the same set succeeds again: the
        # bundle carries no run id or freshness, so replay protection
        # across runs is the caller's job.
        v = ch02.AnchorValidator(["web-1"], KEY)
        findings = [ch02.Finding("F-1", "web-1", W1, "t", "high")]
        self.assertEqual(v.export_signed_bundle(findings),
                         v.export_signed_bundle(findings))

    def test_rejected_finding_reserves_neither_id_nor_anchor(self):
        v = ch02.AnchorValidator(["web-1"], KEY)
        accepted, rejected = v.validate([
            ch02.Finding("F-1", "web-1", "not-a-hash", "t", "high"),
            ch02.Finding("F-1", "web-1", W1, "t", "high")])
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(rejected), 1)

    def test_heartbeat_does_not_update_the_claim_object(self):
        store = ch06.TicketStore()
        try:
            store.create_ticket("T-1", "check")
            claim = store.claim("T-1", "worker", 60, now=0)
            self.assertTrue(store.heartbeat(claim, 600, now=10))
            # Claim is frozen: its lease_expires_at is the original one.
            # The store's lease is authoritative (see get()).
            self.assertEqual(claim.lease_expires_at, 60.0)
            self.assertEqual(store.get("T-1")["lease_expires_at"], 610.0)
            self.assertTrue(store.complete(claim, "done", now=100))
        finally:
            store.close()

    def test_claim_none_covers_missing_done_and_held(self):
        store = ch06.TicketStore()
        try:
            self.assertIsNone(store.claim("missing", "w", 60, now=0))
            store.create_ticket("T-1", "check")
            claim = store.claim("T-1", "w", 60, now=0)
            self.assertIsNone(store.claim("T-1", "other", 60, now=1))
            store.complete(claim, "done", now=2)
            self.assertIsNone(store.claim("T-1", "other", 60, now=3))
            # get() is how a caller tells the three apart.
            self.assertIsNone(store.get("missing"))
            self.assertEqual(store.get("T-1")["status"], "done")
        finally:
            store.close()

    def test_empty_exploration_is_ok_but_not_coverage(self):
        report = ch01.check_graph_integrity(["web"], [], [], [])
        self.assertTrue(report.ok)
        self.assertEqual(report.unexplored_authorized, ["web"])


if __name__ == "__main__":
    unittest.main()
