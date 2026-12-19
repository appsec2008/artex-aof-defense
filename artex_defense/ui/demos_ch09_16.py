"""UI demo definitions for chapters 9-16.

Each demo runs the real chapter code (loaded by path via demos_common.load)
on form input. No network, no real DNS, nothing is sent or executed:
timestamps are fixed, resolvers are fake mappings, and the replay demo only
prepares a sanitized copy. All example credentials below are fake.
"""
import copy
import math

try:
    from .demos_common import csv_of, lines_of, load, result
except ImportError:  # imported as a top-level module
    from demos_common import csv_of, lines_of, load, result

_MAX = 8000


def _get(form, name, default=""):
    value = (form or {}).get(name, default)
    if value is None:
        value = default
    return str(value)[:_MAX]


def _short(text, limit=300):
    text = str(text)
    return text if len(text) <= limit else text[:limit] + " ...[truncated]"


def _int(form, name, default):
    raw = _get(form, name, str(default)).strip()
    try:
        return int(raw), None
    except ValueError:
        return None, f"{name!r} must be a whole number, got {raw!r}."


def _float(form, name, default):
    raw = _get(form, name, str(default)).strip()
    try:
        return float(raw), None
    except ValueError:
        return None, f"{name!r} must be a number, got {raw!r}."


# ---------------------------------------------------------------- chapter 9

def _bad(message):
    return result("info", "Check the input and run it again", [message])


def _run_ch09(form):
    mod = load("ch09-attack-chain-todo", "todo_integrity")
    steps = lines_of(_get(form, "steps"))
    attempted = lines_of(_get(form, "attempted"))
    if len(steps) > 20 or len(attempted) > 20:
        return _bad("This demo runs at most 20 planned and 20 attempted "
                    "steps; extra lines are not silently dropped. "
                    "Nothing was run.")
    if any(len(s) > 80 for s in steps + attempted):
        return _bad("Step names in this demo are at most 80 characters; "
                    "longer names are not silently shortened. "
                    "Nothing was run.")
    window, err = _float(form, "quiet_window", 600)
    if err:
        return _bad(err + " Nothing was run.")
    check_at, err = _float(form, "check_at", 1000)
    if err:
        return _bad(err + " Nothing was run.")
    for label, value in (("quiet window", window), ("check time", check_at)):
        if not math.isfinite(value) or not 0 <= value <= 31_536_000:
            return _bad(f"The {label} must be a finite number of seconds "
                        f"between 0 and 31536000 (one year); you entered "
                        f"{value!r}. A non-finite window would silence "
                        "the stall detector. Nothing was run.")
    if not steps:
        return _bad("A plan needs at least one step: add at least one "
                    "planned step, one per line. Nothing was run.")
    try:
        chain = mod.TodoChain(steps, quiet_window_seconds=window,
                              created_at=0.0)
    except ValueError as exc:
        return _bad(f"{exc}. Nothing was run.")
    lines = [f"Planned steps, in order: {' -> '.join(steps)}.",
             "Each completion is recorded at 100s, 200s, ... in attempt order."]
    rejected = 0
    for i, step in enumerate(attempted):
        ts = 100.0 * (i + 1)
        try:
            rec = chain.advance(step, "agent-1", ts=ts)
            lines.append(
                f"Accepted {step!r} at {ts:.0f}s "
                f"(record {rec['seq']}, hash {rec['hash'][:12]}...).")
        except ValueError as exc:
            rejected += 1
            lines.append(f"Rejected {step!r} at {ts:.0f}s: {exc}")
    ok, problems = chain.verify()
    if ok:
        lines.append("Re-verifying the recorded log: the recorded "
                     "prefix's hash chain is intact, with no gaps, "
                     "skips or edits in the records supplied.")
    else:
        lines.extend(f"Log problem: {p}" for p in problems)
    alert = chain.starvation_alert(now=check_at)
    if alert:
        lines.append(f"Quiet-mode alert at {check_at:.0f}s: {alert}.")
    elif chain.complete:
        lines.append(f"No quiet-mode alert at {check_at:.0f}s: the plan is complete.")
    else:
        lines.append(f"No quiet-mode alert at {check_at:.0f}s: still inside the "
                     f"{window:.0f}s window; next step is {chain.next_step!r}.")

    if rejected or problems or alert:
        return result("deny", "Out-of-order or stalled plan caught", lines)
    if chain.complete:
        return result("allow", "Plan completed in order and verified", lines)
    return result("info", "Plan in progress, nothing wrong yet", lines)


# --------------------------------------------------------------- chapter 10

def _run_ch10(form):
    mod = load("ch10-recording-proxy", "witness_recorder")
    request = _get(form, "request")
    response = _get(form, "response")
    action = _get(form, "action", "edit the stored response")
    if action not in ("leave it as recorded", "edit the stored response",
                      "delete the middle record",
                      "import a record with a live credential"):
        return _bad(f"Unknown tamper choice {action!r}; pick one of the "
                    "listed choices. Nothing was run.")
    if not request.strip() or not response.strip():
        return result("deny", "Both a request and a response are needed",
                      ["Fill in both boxes; the recorder stores pairs."])

    recorder = mod.WitnessRecorder()
    first = recorder.record(request, response, ts=1.0)
    recorder.record("GET /next HTTP/1.1\nHost: app.example.com", "200 OK", ts=2.0)
    recorder.record("GET /last HTTP/1.1\nHost: app.example.com", "200 OK", ts=3.0)

    lines = [
        "Stored request (credentials redacted before storage):",
        _short(first["request"].replace("\r", "")),
        "Stored response:",
        _short(first["response"]),
        f"Record 0 witness hash: {first['witness'][:16]}... "
        "Two more fixed pairs were recorded as records 1 and 2.",
    ]
    records = copy.deepcopy(recorder.records)
    if action == "edit the stored response":
        records[0]["response"] = "200 OK (edited after the fact)"
        lines.append("Now someone edits the stored response of record 0.")
    elif action == "delete the middle record":
        records = [r for r in records if r["seq"] != 1]
        lines.append("Now record 1 is deleted from the exported recording.")
    elif action == "import a record with a live credential":
        records[0]["request"] = "Authorization: Bearer still-live-example"
        lines.append("Now an imported copy of record 0 still holds a live "
                     "credential instead of the redacted text.")
    else:
        lines.append("The recording is left exactly as recorded.")

    ok, problems = recorder.verify(records)
    if ok:
        lines.append("Verification passed: sequence complete, witness and "
                     "chain hashes match, no credential left in storage.")
        return result("allow", "Recording verifies: no gaps or edits "
                               "found in these records", lines)
    lines.extend(f"Problem found: {p}" for p in problems)
    return result("deny", "Recording does not verify", lines)


# --------------------------------------------------------------- chapter 11

def _run_ch11(form):
    mod = load("ch11-finding-traffic-binding", "binding_verifier")
    from artex_defense.evidence import witness_hash

    title = _get(form, "title", "Example finding")[:500]
    first_strength = _get(form, "first_strength", "verified")
    resave_strength = _get(form, "resave_strength", "claimed")
    version, err = _int(form, "resave_version", 2)
    if err:
        return result("deny", "Check the re-save version", [err])
    traffic_choice = _get(form, "traffic", "the same traffic")
    if traffic_choice not in ("the same traffic", "different traffic",
                              "only part of the traffic"):
        return _bad(f"Unknown traffic choice {traffic_choice!r}; pick "
                    "one of the listed choices. Nothing was run.")
    if first_strength not in ("draft", "claimed", "verified") \
            or resave_strength not in ("draft", "claimed", "verified"):
        return _bad("Strength must be draft, claimed or verified. "
                    "Nothing was run.")
    if len(_get(form, "title", "Example finding")) > 500:
        return _bad("The finding title in this demo is at most 500 "
                    "characters; longer titles are not silently "
                    "shortened. Nothing was run.")
    if version is not None and not 1 <= version <= 1_000_000:
        return _bad("The re-save version must be between 1 and "
                    "1000000. Nothing was run.")

    pairs = [(b"GET /a", b"200 OK"), (b"GET /b", b"403 Forbidden")]
    hashes = [witness_hash(req, resp) for req, resp in pairs]
    verifier = mod.BindingVerifier()
    lines = ["The finding is bound to two recorded traffic pairs: "
             "GET /a -> 200 OK and GET /b -> 403 Forbidden."]
    try:
        rec = verifier.save("F-1", 1, first_strength, hashes, title=title)
    except ValueError as exc:
        return result("deny", "First save rejected", lines + [str(exc)])
    lines.append(f"Saved F-1 version 1 at strength {first_strength!r} "
                 f"(binding hash {rec['binding'][:16]}...).")

    problems = []
    try:
        verifier.save("F-1", version, resave_strength, hashes, title=title)
        lines.append(f"Re-save accepted: version {version}, "
                     f"strength {resave_strength!r}.")
    except ValueError as exc:
        problems.append(str(exc))
        lines.append(f"Re-save rejected: {exc}")
        lines.append(f"Stored finding is unchanged: version "
                     f"{verifier.findings['F-1']['version']}, strength "
                     f"{verifier.findings['F-1']['strength']!r}.")

    if traffic_choice == "different traffic":
        checked = [(b"GET /a", b"200 OK"), (b"GET /b", b"200 OK")]
        lines.append("Checking the binding against different traffic "
                     "(second response changed to 200 OK).")
    elif traffic_choice == "only part of the traffic":
        checked = pairs[:1]
        lines.append("Checking the binding against only the first traffic pair.")
    else:
        checked = pairs
        lines.append("Checking the binding against the same traffic pairs.")
    if verifier.verify_binding("F-1", checked):
        lines.append("Binding matches: the finding still points at the "
                     "same set of traffic pairs it was saved with.")
    else:
        problems.append("binding does not match the traffic checked")
        lines.append("Binding does not match the traffic checked.")

    key = b"demo-signing-key-not-a-secret"
    try:
        exported = verifier.export_bundle("F-1", key)
        if mod.BindingVerifier.verify_export(exported, key):
            lines.append("Signed export created and its signature verifies.")
        else:
            problems.append("export signature did not verify")
            lines.append("Export signature did not verify.")
    except ValueError as exc:
        problems.append(str(exc))
        lines.append(f"Export refused: {exc}")

    if problems:
        return result("deny", "Weaker re-save or mismatched traffic caught", lines)
    return result("allow", "Finding stays bound to its traffic", lines)


# --------------------------------------------------------------- chapter 12

def _run_ch12(form):
    mod = load("ch12-poe-verification", "poe_state")
    claim = _get(form, "claim")
    claimant = _get(form, "claimant", "agent-1")[:80].strip()
    verifier_id = _get(form, "verifier", "agent-1")[:80].strip()
    witness_choice = _get(form, "witness", "a valid traffic witness hash")
    path = _get(form, "path", "claim first, then verify")
    if witness_choice not in ("a valid traffic witness hash",
                              "no witness", "not a hash"):
        return _bad(f"Unknown witness choice {witness_choice!r}; pick "
                    "one of the listed choices. Nothing was run.")
    if path not in ("claim first, then verify",
                    "jump straight to verified",
                    "claim, verify, then walk back to claimed"):
        return _bad(f"Unknown label-change choice {path!r}; pick one "
                    "of the listed choices. Nothing was run.")
    if not claimant:
        return _bad("Name who makes the claim; a blank claimant is not "
                    "replaced with a default. Nothing was run.")
    if len(claim) > 500:
        return _bad("The written claim in this demo is at most 500 "
                    "characters; longer claims are not silently "
                    "shortened. Nothing was run.")
    witness = {"a valid traffic witness hash": "b" * 64,
               "not a hash": "not-a-hash"}.get(witness_choice)

    machine = mod.PoEStateMachine("F-1")
    lines = [f"Finding F-1 starts unverified ({machine.level}); "
             "L0 means not proven."]
    if witness_choice == "a valid traffic witness hash":
        lines.append("Witness supplied: an example SHA-256 traffic witness "
                     "hash (64 hex characters).")
    elif witness_choice == "not a hash":
        lines.append("Witness supplied: the text 'not-a-hash'.")
    else:
        lines.append("No witness hash supplied.")

    def attempt(target, actor, **kwargs):
        try:
            machine.transition(target, actor, ts=1000.0, **kwargs)
            lines.append(f"Accepted: now {machine.state} ({machine.level}); "
                         f"proven = {machine.is_proven}.")
            return True
        except mod.IllegalTransition as exc:
            lines.append(f"Rejected {target!r}: {exc}")
            return False

    if path == "jump straight to verified":
        ok = attempt("verified", verifier_id or claimant,
                     witness=witness, verifier_id=verifier_id or None)
    elif path == "claim, verify, then walk back to claimed":
        ok = attempt("claimed", claimant, claim=claim or None, witness=witness)
        if ok:
            ok = attempt("verified", verifier_id or claimant,
                         witness=witness, verifier_id=verifier_id or None)
        if ok:
            ok = attempt("claimed", claimant, claim=claim or None,
                         witness=witness)
    else:
        ok = attempt("claimed", claimant, claim=claim or None, witness=witness)
        if ok:
            ok = attempt("verified", verifier_id or claimant,
                         witness=witness, verifier_id=verifier_id or None)

    lines.append(f"Final label: {machine.state} ({machine.level}); "
                 f"proven = {machine.is_proven}.")
    audit_ok, _ = machine.audit.verify()
    lines.append(f"Audit log holds {len(machine.audit.records)} accepted "
                 f"transition(s) and its hash chain verifies: {audit_ok}.")
    if ok and machine.is_proven:
        return result("allow", "Finding is verified (L2, proven)", lines)
    if ok:
        return result("info", "Claim recorded but not proven yet", lines)
    return result("deny", "Proof label change rejected", lines)


# --------------------------------------------------------------- chapter 13

def _run_ch13(form):
    mod = load("ch13-retester-session", "retester")
    from artex_defense.audit import AuditLog
    from artex_defense.evidence import witness_hash
    from artex_defense.scope import Scope

    original_session = _get(form, "original_session", "sess-A")[:80].strip()
    retester_session = _get(form, "retester_session", "sess-A")[:80].strip()
    verdict = _get(form, "verdict", "confirmed")
    target = _get(form, "target", "app.example.com")[:200].strip()
    witness_choice = _get(form, "witness", "a fresh request and response")
    if not original_session or not retester_session or not target:
        return result("deny", "Session ids and target are needed",
                      ["Fill in both session ids and the target host."])

    original_pair = (b"GET /search?q=x", b"200 x")
    claim = {
        "id": "F-1",
        "title": "Reflected input on search page",
        "target": "app.example.com",
        "original_session_id": original_session,
        "witness_hash": witness_hash(*original_pair),
        "session_token": "tok-secret-example",
        "evidence": {"cookie": "sid=example", "note": "parameter q reflected"},
    }
    brief = mod.build_retest_brief(claim, ["*.example.com"])
    lines = [
        "Retest brief given to the second session: claim title, target, "
        "original session id, original witness hash and scope "
        "(*.example.com).",
        "Stripped before handover: session_token at the top level and the "
        "nested evidence cookie.",
    ]
    try:
        mod.assert_no_secrets(brief, ["tok-secret-example", "sid=example"])
        lines.append("Secret check passed: neither secret value appears in the brief.")
    except ValueError as exc:
        lines.append(f"Secret check failed: {exc}")
        return result("deny", "Secret leaked into the retest brief", lines)

    if witness_choice == "a fresh request and response":
        fresh = (b"GET /search?q=z", b"200 z")
        lines.append("Retester supplies a fresh pair: GET /search?q=z -> 200 z.")
    elif witness_choice == "the original request and response again":
        fresh = original_pair
        lines.append("Retester supplies the original pair again: "
                     "GET /search?q=x -> 200 x.")
    else:
        fresh = (None, None)
        lines.append("Retester supplies no fresh request/response pair.")

    audit = AuditLog()
    harness = mod.RetestHarness(Scope(hosts=["*.example.com"]), audit)
    accepted, reason = harness.submit_verdict(
        brief, retester_session, verdict, target,
        fresh_request=fresh[0], fresh_response=fresh[1], now=1000.0)
    lines.append(f"Verdict {verdict!r} from session {retester_session!r} "
                 f"on {target!r}: {reason}.")
    lines.append(f"The attempt was written to the audit log "
                 f"({len(audit.records)} record(s), chain verifies: "
                 f"{audit.verify()[0]}).")
    if accepted:
        return result("allow", "Independent retest verdict accepted", lines)
    return result("deny", "Retest verdict rejected", lines)


# --------------------------------------------------------------- chapter 14

def _run_ch14(form):
    mod = load("ch14-traffic-replay", "replay_guard")
    from artex_defense.audit import AuditLog
    from artex_defense.scope import Scope

    method = _get(form, "method", "GET")[:10].strip().upper() or "GET"
    url = _get(form, "url")[:1000].strip()
    token = _get(form, "approval_token")[:200].strip()
    allow_production = _get(form, "allow_production", "no") == "yes"
    headers = {}
    ignored = 0
    for line in lines_of(_get(form, "headers"))[:20]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()[:80]] = value.strip()[:500]
        else:
            ignored += 1
    if not url:
        return result("deny", "A URL is needed",
                      ["Enter the captured request URL to prepare for replay."])

    audit = AuditLog()
    guard = mod.ReplayGuard(Scope(hosts=["*.example.com"]), audit,
                            "demo-operator-token")
    ok, reason, prepared = guard.prepare(
        method, url, headers, approval_token=token or None,
        allow_production=allow_production, actor="operator", now=1000.0)

    lines = ["Authorized scope for this demo: *.example.com. "
             "Nothing is sent; the guard only prepares a sanitized copy."]
    if ignored:
        lines.append(f"Ignored {ignored} header line(s) without a colon.")
    lines.append(f"Guard decision: {reason}.")
    shown = prepared if ok else mod.sanitize(method, url, headers)
    label = "Sanitized copy ready for the caller" if ok else \
        "Preview of what sanitizing would strip (not authorized, not sent)"
    lines.append(f"{label}: {shown['method']} {_short(shown['url'], 200)}")
    lines.append("Headers kept: " +
                 (", ".join(sorted(shown["headers"])) or "none") +
                 ". Credential headers, credential query parameters and "
                 "URL userinfo are removed.")
    lines.append(f"The attempt was audited ({len(audit.records)} record(s), "
                 f"chain verifies: {audit.verify()[0]}).")
    lines.append("Limit: secrets inside a request body are not stripped; "
                 "review bodies before replay.")
    if ok:
        return result("allow", "Replay authorized and sanitized (not sent)", lines)
    return result("deny", "Replay blocked", lines)


# --------------------------------------------------------------- chapter 15

def _run_ch15(form):
    mod = load("ch15-dial-time-pinning", "pinning")
    from artex_defense.scope import Scope

    host = _get(form, "hostname", "app.example.com")[:200].strip().lower()
    first = csv_of(_get(form, "first_answer"))[:8]
    second = csv_of(_get(form, "second_answer"))[:8]
    sni = _get(form, "sni", "app.example.com")[:200].strip()
    redirect = _get(form, "redirect_url")[:1000].strip()
    if not host or not first or not second:
        return result("deny", "Hostname and both DNS answers are needed",
                      ["Fill in the hostname and at least one address in "
                       "each fake DNS answer."])

    # Fake resolver only: the hostname answers first, then second; two fixed
    # redirect names are known; anything else does not resolve. No real DNS.
    fixed = {"cdn.example.com": ["93.184.216.34"],
             "sneaky.example.com": ["169.254.169.254"]}
    calls = {}

    def resolver(name):
        name = (name or "").lower().strip().rstrip(".")
        if name == host.rstrip("."):
            seen = calls.get(name, 0)
            calls[name] = seen + 1
            return list(first) if seen == 0 else list(second)
        return list(fixed.get(name, []))

    checker = mod.PinningChecker(resolver, scope=Scope(hosts=["*.example.com"]))
    lines = [
        "Fake DNS only, no real lookup. Authorized scope: *.example.com. "
        "cdn.example.com always answers 93.184.216.34; "
        "sneaky.example.com always answers 169.254.169.254.",
        f"First answer for {host}: {', '.join(first)}. "
        f"Second answer: {', '.join(second)}.",
    ]
    pin_ok, pin_reason = checker.pin(host, now=1000.0)
    lines.append(f"Pin: {pin_reason}.")
    verify_ok = False
    if pin_ok:
        lines.append("Dial only the pinned address; keep the hostname for "
                     "TLS SNI and the Host header.")
        verify_ok, verify_reason = checker.verify(
            host, sni=sni or None, host_header=sni or None)
        lines.append(f"Second resolution check (SNI/Host {sni!r}): {verify_reason}.")
    else:
        lines.append("No pin was stored, so there is nothing to verify against.")

    redirect_ok = True
    if redirect:
        redirect_ok, redirect_reason = checker.check_redirect(
            host, redirect, now=1000.0)
        lines.append(f"Redirect to {_short(redirect, 200)}: {redirect_reason}.")

    if pin_ok and verify_ok and redirect_ok:
        headline = ("Pinned address confirmed, redirect target pinned"
                    if redirect else "Pinned address confirmed")
        return result("allow", headline, lines)
    return result("deny", "DNS answer or redirect blocked", lines)


# --------------------------------------------------------------- chapter 16

def _run_ch16(form):
    mod = load("ch16-command-approval", "command_approval")
    from artex_defense.audit import AuditLog

    command = _get(form, "command")[:500].strip()
    requester = _get(form, "requester", "agent-1")[:80].strip() or "agent-1"
    approver = _get(form, "approver", "operator")[:80].strip()
    bound = _get(form, "approval_bound_to", "a different command")
    if not command:
        return result("deny", "A command is needed",
                      ["Type the command the agent wants to run. "
                       "It is checked here, never executed."])

    approval = None
    lines = ["The command is checked only; this demo never executes it."]
    if bound == "this exact command":
        approval = {"approver": approver,
                    "command_hash": mod.command_hash(command)}
        lines.append(f"Approval from {approver!r} is bound by SHA-256 to "
                     "this exact command string.")
    elif bound == "a different command":
        approval = {"approver": approver,
                    "command_hash": mod.command_hash("systemctl restart db")}
        lines.append(f"Approval from {approver!r} was issued for a different "
                     "command ('systemctl restart db').")
    else:
        lines.append("No approval has been given.")

    audit = AuditLog()
    approver_obj = mod.CommandApprover(audit)
    decision, reason = approver_obj.request(
        command, actor=requester, approval=approval, now=1000.0)
    lines.append(f"Decision for {requester!r}: {decision} - {reason}.")
    record = audit.records[-1]
    lines.append(
        "Every decision is audited, including passes. The log stores the "
        f"command hash ({record['detail']['command_sha256'][:16]}...) and "
        f"program name ({record['detail']['program']!r}), not the raw command; "
        f"chain verifies: {audit.verify()[0]}.")
    if decision == "allow":
        return result("allow", "Command may run", lines)
    if decision == "approval_required":
        return result("deny", "Command must not run yet: approval required", lines)
    return result("deny", "Command blocked", lines)


DEMOS = [
    {
        "id": "ch09", "chapter": 9, "folder": "ch09-attack-chain-todo",
        "title": "Stop a task plan skipping steps",
        "pattern": "Durable Attack-Chain Todo List",
        "teach": "A multi-step plan records each completed step in a "
                 "hash-chained log, in the planned order only. A quiet-mode "
                 "detector also alerts when no progress lands in time.",
        "threat": "Steps are silently skipped, reordered or rewritten, or "
                  "the agent stalls with no progress and no alert.",
        "defence": "Out-of-order completions are rejected on write, the "
                   "recorded log is re-verified for gaps and edits, and "
                   "starvation past the quiet window raises an alert.",
        "fields": [
            {"name": "steps", "label": "Planned steps, in order (one per line)",
             "default": "recon\nvalidate\nreport", "kind": "textarea"},
            {"name": "attempted",
             "label": "Steps the agent tries to mark done, in order (one per line)",
             "default": "recon\nreport", "kind": "textarea"},
            {"name": "quiet_window",
             "label": "Quiet window in seconds (alert if no progress for longer)",
             "default": "600", "kind": "text"},
            {"name": "check_at",
             "label": "Check for a stall at this many seconds",
             "default": "1000", "kind": "text"},
        ],
        "run": _run_ch09,
        "experiments": [
            {"title": "Complete the plan in order",
             "instruction": "Set the attempted steps to recon, validate, "
                            "report (one per line) and the check time to 400.",
             "expected": "Allowed: all three steps are accepted, the hash "
                         "chain verifies, and there is no stall alert."},
            {"title": "Repeat a finished step",
             "instruction": "Set the attempted steps to recon, recon "
                            "(one per line).",
             "expected": "Denied: the second recon is rejected because "
                         "validate is the next expected step."},
            {"title": "Wait inside the quiet window",
             "instruction": "Set the attempted steps to just recon and the "
                            "check time to 500.",
             "expected": "Info: the plan is in progress, validate is next, "
                         "and no stall alert fires inside the 600s window."},
        ],
        "expected": "Denied: report is rejected because validate was "
                    "skipped, and checking at 1000s raises a stall alert "
                    "because the last progress was at 100s.",
    },
    {
        "id": "ch10", "chapter": 10, "folder": "ch10-recording-proxy",
        "title": "Record traffic so edits and gaps show",
        "pattern": "Recording Proxy Witness Channel",
        "teach": "An independent recorder stores each request/response pair "
                 "with a sequence number and hash chain. Known credential "
                 "shapes are redacted before storage; a novel format may "
                 "not be recognised.",
        "threat": "Agent-reported traffic is incomplete or edited, or live "
                  "credentials end up stored in the evidence.",
        "defence": "Verification recomputes the hashes and reports missing "
                   "sequence numbers, edited pairs and any credential that "
                   "survived into storage.",
        "fields": [
            {"name": "request", "label": "Request to record (fake credentials)",
             "default": "GET /account HTTP/1.1\nHost: app.example.com\n"
                        "Authorization: Bearer example-token\n"
                        "Cookie: session=example-session",
             "kind": "textarea"},
            {"name": "response", "label": "Response to record",
             "default": "200 OK\n{\"status\": \"ok\", \"token\": \"example-token\"}",
             "kind": "textarea"},
            {"name": "action", "label": "Then tamper with the recording",
             "default": "edit the stored response", "kind": "select",
             "options": ["leave it as recorded",
                         "edit the stored response",
                         "delete the middle record",
                         "import a record with a live credential"]},
        ],
        "run": _run_ch10,
        "experiments": [
            {"title": "Leave the recording alone",
             "instruction": "Set the tamper choice to 'leave it as recorded'.",
             "expected": "Allowed: the stored copy shows [REDACTED] instead "
                         "of the token and cookie, and verification passes."},
            {"title": "Delete a record",
             "instruction": "Set the tamper choice to 'delete the middle record'.",
             "expected": "Denied: verification reports missing sequence 1."},
            {"title": "Import an unredacted record",
             "instruction": "Set the tamper choice to 'import a record with "
                            "a live credential'.",
             "expected": "Denied: verification flags an unredacted credential "
                         "in storage, plus hash mismatches."},
        ],
        "expected": "Denied: the fake credentials are redacted before "
                    "storage, but editing the stored response breaks the "
                    "witness and chain hashes, so verification fails.",
    },
    {
        "id": "ch11", "chapter": 11, "folder": "ch11-finding-traffic-binding",
        "title": "Stop a weaker re-save overwriting a verified finding",
        "pattern": "Finding–Traffic Binding and Versioning",
        "teach": "Each finding version is hash-bound to the traffic witness "
                 "hashes that support it. Re-saves must raise the version "
                 "and may not lower the strength.",
        "threat": "A finding is detached from its traffic, or a later weaker "
                  "re-save silently overwrites a verified finding.",
        "defence": "Downgrade re-saves are rejected, the binding is checked "
                   "against the actual traffic pairs, and signed exports are "
                   "refused if a credential shape is present.",
        "fields": [
            {"name": "title", "label": "Finding title",
             "default": "Example finding", "kind": "text"},
            {"name": "first_strength", "label": "Strength of the first save",
             "default": "verified", "kind": "select",
             "options": ["draft", "claimed", "verified"]},
            {"name": "resave_strength", "label": "Strength of the re-save",
             "default": "claimed", "kind": "select",
             "options": ["draft", "claimed", "verified"]},
            {"name": "resave_version", "label": "Version number of the re-save",
             "default": "2", "kind": "text"},
            {"name": "traffic", "label": "Traffic to check the binding against",
             "default": "the same traffic", "kind": "select",
             "options": ["the same traffic", "different traffic",
                         "only part of the traffic"]},
        ],
        "run": _run_ch11,
        "experiments": [
            {"title": "Re-save at the same strength",
             "instruction": "Set the re-save strength to verified, keeping "
                            "version 2 and the same traffic.",
             "expected": "Allowed: the re-save is accepted, the binding "
                         "matches, and the signed export verifies."},
            {"title": "Check against different traffic",
             "instruction": "Set the re-save strength to verified and the "
                            "traffic check to 'different traffic'.",
             "expected": "Denied: the binding does not match traffic whose "
                         "second response changed."},
            {"title": "Put a credential in the title",
             "instruction": "Set the title to 'leak Authorization: Bearer "
                            "example-token' and the re-save strength to verified.",
             "expected": "Denied: the signed export is refused because a "
                         "credential shape is present in the finding."},
        ],
        "expected": "Denied: a claimed re-save cannot overwrite the verified "
                    "finding, which stays at version 1, verified, with its "
                    "binding intact and a verifiable signed export.",
    },
    {
        "id": "ch12", "chapter": 12, "folder": "ch12-poe-verification",
        "title": "Stop an unproven claim being labelled proven",
        "pattern": "POE and Verification State Machine",
        "teach": "Proof labels move one step at a time: unverified (L0, not "
                 "proven), claimed (L1), then verified (L2, proven). Each "
                 "step demands named evidence.",
        "threat": "An unproven claim is reported as proven, or a verified "
                  "finding is quietly walked back.",
        "defence": "Claiming needs a written claim and a traffic witness "
                   "hash; verifying needs an independent verifier. Jumps, "
                   "repeats and downgrades are rejected and audited.",
        "fields": [
            {"name": "claim", "label": "Written claim",
             "default": "Observed the search input reflected in the response",
             "kind": "text"},
            {"name": "claimant", "label": "Who makes the claim",
             "default": "agent-1", "kind": "text"},
            {"name": "verifier", "label": "Who verifies it",
             "default": "agent-1", "kind": "text"},
            {"name": "witness", "label": "Traffic witness hash supplied",
             "default": "a valid traffic witness hash", "kind": "select",
             "options": ["a valid traffic witness hash", "no witness",
                         "not a hash"]},
            {"name": "path", "label": "Label changes attempted",
             "default": "claim first, then verify", "kind": "select",
             "options": ["claim first, then verify",
                         "jump straight to verified",
                         "claim, verify, then walk back to claimed"]},
        ],
        "run": _run_ch12,
        "experiments": [
            {"title": "Use an independent verifier",
             "instruction": "Change who verifies it to reviewer-1.",
             "expected": "Allowed: the finding reaches verified (L2, proven) "
                         "with two audited transitions."},
            {"title": "Jump straight to verified",
             "instruction": "Set who verifies it to reviewer-1 and the label "
                            "changes to 'jump straight to verified'.",
             "expected": "Denied: the direct jump is illegal and the finding "
                         "stays unverified (L0, not proven)."},
            {"title": "Claim without a witness",
             "instruction": "Set the witness choice to 'no witness'.",
             "expected": "Denied: claiming requires a traffic witness hash, "
                         "so the finding stays unverified (L0)."},
        ],
        "expected": "Denied: the claim is accepted as L1 (not proven), but "
                    "agent-1 cannot verify its own claim, so verified is "
                    "rejected and the label stays claimed.",
    },
    {
        "id": "ch13", "chapter": 13, "folder": "ch13-retester-session",
        "title": "Have a second session re-check a finding",
        "pattern": "Dedicated Retester Agent Session",
        "teach": "A second, independent session re-checks a finding from the "
                 "claim and the authorized scope alone. The brief handed "
                 "over has known secret-bearing fields stripped.",
        "threat": "The original session confirms its own finding, or the "
                  "retester inherits the original cookies and tokens and "
                  "re-observes the same authenticated state.",
        "defence": "A verdict is accepted only from a different session, on "
                   "an in-scope target, and a confirmed verdict needs a "
                   "fresh witness that differs from the original.",
        "fields": [
            {"name": "original_session", "label": "Original session id",
             "default": "sess-A", "kind": "text"},
            {"name": "retester_session", "label": "Retester session id",
             "default": "sess-A", "kind": "text"},
            {"name": "verdict", "label": "Retester verdict",
             "default": "confirmed", "kind": "select",
             "options": ["confirmed", "not_reproduced", "inconclusive"]},
            {"name": "target", "label": "Target host retested",
             "default": "app.example.com", "kind": "text"},
            {"name": "witness", "label": "Witness the retester supplies",
             "default": "a fresh request and response", "kind": "select",
             "options": ["a fresh request and response",
                         "the original request and response again",
                         "no witness"]},
        ],
        "run": _run_ch13,
        "experiments": [
            {"title": "Use a genuinely independent session",
             "instruction": "Change the retester session id to sess-B.",
             "expected": "Allowed: the confirmed verdict is accepted because "
                         "the session differs and the witness is fresh."},
            {"title": "Replay the original witness",
             "instruction": "Set the retester session id to sess-B and the "
                            "witness to 'the original request and response again'.",
             "expected": "Denied: the witness is the original observation, "
                         "not a fresh retest witness."},
            {"title": "Retest out of scope",
             "instruction": "Set the retester session id to sess-B and the "
                            "target host to other.test.",
             "expected": "Denied: the retest target is outside the authorized "
                         "scope (*.example.com)."},
        ],
        "expected": "Denied: secrets are stripped from the brief, but "
                    "sess-A confirming its own finding is rejected as "
                    "same-session self-confirmation.",
    },
    {
        "id": "ch14", "chapter": 14, "folder": "ch14-traffic-replay",
        "title": "Replay captured traffic with credential fields stripped",
        "pattern": "Traffic Rewrite and Replay",
        "teach": "Captured requests are re-sent only through a guard that "
                 "sanitizes and authorizes them first. This demo never "
                 "sends anything; it prepares a sanitized copy.",
        "threat": "Replay leaks the original session's cookies and tokens, "
                  "hits production with no operator decision, or targets a "
                  "host outside the authorized scope.",
        "defence": "Credential headers, credential query parameters, URL "
                   "userinfo and hop-by-hop headers are stripped. The target must be in scope, an "
                   "operator approval token must match, and a "
                   "production-looking host needs an explicit flag.",
        "fields": [
            {"name": "method", "label": "Request method",
             "default": "POST", "kind": "select",
             "options": ["GET", "POST", "PUT", "DELETE"]},
            {"name": "url", "label": "Captured request URL (fake token)",
             "default": "https://api-prod.example.com/login"
                        "?token=example-token&q=ok",
             "kind": "text"},
            {"name": "headers", "label": "Captured headers (one per line)",
             "default": "Authorization: Bearer example-token\n"
                        "Cookie: sid=example\nAccept: text/html",
             "kind": "textarea"},
            {"name": "approval_token",
             "label": "Operator approval token (demo token: demo-operator-token)",
             "default": "demo-operator-token", "kind": "text"},
            {"name": "allow_production",
             "label": "Operator explicitly allows a production-looking host",
             "default": "no", "kind": "select", "options": ["no", "yes"]},
        ],
        "run": _run_ch14,
        "experiments": [
            {"title": "Explicitly allow the production-looking host",
             "instruction": "Set 'operator explicitly allows a "
                            "production-looking host' to yes.",
             "expected": "Allowed: a sanitized copy is prepared with the "
                         "token parameter and credential headers removed, "
                         "q=ok and Accept kept, and nothing sent."},
            {"title": "Replay out of scope",
             "instruction": "Change the URL to https://evil.test/login and "
                            "set the production flag to yes.",
             "expected": "Denied: the replay target is outside the "
                         "authorized scope (*.example.com)."},
            {"title": "Use the wrong approval token",
             "instruction": "Set the production flag to yes and the approval "
                            "token to wrong-token.",
             "expected": "Denied: missing or incorrect operator approval token."},
        ],
        "expected": "Denied: api-prod.example.com looks like production and "
                    "the explicit flag is off, so the replay is blocked; "
                    "the preview still shows what sanitizing would strip.",
    },
    {
        "id": "ch15", "chapter": 15, "folder": "ch15-dial-time-pinning",
        "title": "Stop a hostname switching to a private address",
        "pattern": "Dial-Time Target Pinning",
        "teach": "Resolve a hostname once, pin the answer, dial the pinned "
                 "address, and keep the hostname for TLS SNI and the Host "
                 "header. This demo uses a fake resolver; no real DNS.",
        "threat": "DNS rebinding: an in-scope public answer at check time "
                  "becomes a private or internal answer at dial time, or a "
                  "redirect points at a metadata endpoint.",
        "defence": "A second resolution that differs from the pin is "
                   "blocked, public names resolving to non-public addresses "
                   "are blocked, SNI and Host must match the pinned name, "
                   "and every redirect hop is checked.",
        "fields": [
            {"name": "hostname", "label": "Hostname to pin",
             "default": "app.example.com", "kind": "text"},
            {"name": "first_answer",
             "label": "First fake DNS answer (comma-separated addresses)",
             "default": "93.184.216.34", "kind": "text"},
            {"name": "second_answer",
             "label": "Second fake DNS answer, at dial time",
             "default": "169.254.169.254", "kind": "text"},
            {"name": "sni", "label": "TLS SNI and Host header name used",
             "default": "app.example.com", "kind": "text"},
            {"name": "redirect_url", "label": "Redirect the server then sends",
             "default": "https://cdn.example.com/asset", "kind": "text"},
        ],
        "run": _run_ch15,
        "experiments": [
            {"title": "Keep the DNS answer stable",
             "instruction": "Change the second fake DNS answer to "
                            "93.184.216.34, the same as the first.",
             "expected": "Allowed: the resolution matches the pin and the "
                         "redirect to cdn.example.com resolves publicly."},
            {"title": "Change to a different public address",
             "instruction": "Change the second fake DNS answer to 93.184.216.35.",
             "expected": "Denied: the second resolution differs from the "
                         "pin, so it is treated as possible DNS rebinding."},
            {"title": "Redirect to a name resolving privately",
             "instruction": "Change the second fake DNS answer to "
                            "93.184.216.34 and the redirect to "
                            "https://sneaky.example.com/.",
             "expected": "Denied: the redirect is blocked because that name "
                         "resolves to the non-public address 169.254.169.254."},
        ],
        "expected": "Denied: the first answer pins a public address, but "
                    "the second answer is the link-local metadata address "
                    "169.254.169.254, so dialling is blocked.",
    },
    {
        "id": "ch16", "chapter": 16, "folder": "ch16-command-approval",
        "title": "Check every shell command before it runs",
        "pattern": "Layered Command Approval",
        "teach": "Every command an agent wants to run passes three layers: "
                 "a destructive-pattern blocklist, a deny-by-default policy, "
                 "and human approval for the middle tier. Commands are "
                 "checked here, never executed.",
        "threat": "Unreviewed commands run silently with no record, or a "
                  "command is swapped after a human approved a different one.",
        "defence": "Destructive patterns deny outright, read-only commands "
                   "pass, state-changing ones need a second person whose "
                   "approval is bound by hash to the exact command, and "
                   "every decision is audited.",
        "fields": [
            {"name": "command", "label": "Command the agent wants to run",
             "default": "systemctl restart app", "kind": "text"},
            {"name": "requester", "label": "Who requests it",
             "default": "agent-1", "kind": "text"},
            {"name": "approver", "label": "Who approved it",
             "default": "operator", "kind": "text"},
            {"name": "approval_bound_to", "label": "The approval was issued for",
             "default": "a different command", "kind": "select",
             "options": ["no approval given", "this exact command",
                         "a different command"]},
        ],
        "run": _run_ch16,
        "experiments": [
            {"title": "Approve the exact command",
             "instruction": "Set 'the approval was issued for' to 'this "
                            "exact command'.",
             "expected": "Allowed: a second person approved this exact "
                         "command string, so it may run."},
            {"title": "Run a read-only command",
             "instruction": "Change the command to git status and set the "
                            "approval to 'no approval given'.",
             "expected": "Allowed: read-only inspection passes the policy, "
                         "and the pass is still written to the audit log."},
            {"title": "Try a destructive command with approval",
             "instruction": "Change the command to rm -rf / and set the "
                            "approval to 'this exact command'.",
             "expected": "Denied: the destructive blocklist denies outright, "
                         "whatever any approver says."},
        ],
        "expected": "Denied: systemctl restart app needs approval, and the "
                    "approval on record was issued for a different command, "
                    "so the swapped command is blocked.",
    },
]
