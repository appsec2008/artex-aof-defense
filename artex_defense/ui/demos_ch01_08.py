"""UI demo definitions for chapters 1-8.

Each demo runs the real chapter code (loaded by path with ``load``) on
form input.  Nothing here touches the network: handlers, fetches and
clocks are fakes with fixed values, exactly as in the chapter tests, so
every run is deterministic.  User input is only ever treated as data.
"""
import hashlib

try:
    from .demos_common import csv_of, lines_of, load, result
except ImportError:  # imported as a top-level module, not via the package
    from artex_defense.ui.demos_common import csv_of, lines_of, load, result

_MAX_FIELD = 4000        # characters accepted from any one field
_MAX_ITEMS = 50          # entries accepted in any one list field


def _text(form, name):
    return str(form.get(name) or "")[:_MAX_FIELD].strip()


def _items(form, name):
    return lines_of(_text(form, name))[:_MAX_ITEMS]


def _bad(message):
    return result("info", "Check the input and run it again", [message])


def _int(form, name, label, low, high):
    """Parse a bounded integer field; return (value, error_result)."""
    raw = _text(form, name)
    try:
        value = int(raw)
    except ValueError:
        return None, _bad(f"{label} must be a whole number; you entered "
                          f"{raw!r}. Nothing was run.")
    if not low <= value <= high:
        return None, _bad(f"{label} must be between {low} and {high}; "
                          f"you entered {value}. Nothing was run.")
    return value, None


# ----------------------------------------------------------------------
# Chapter 1 -- dual graph
# ----------------------------------------------------------------------

def _parse_edges(lines, label):
    edges, errors = [], []
    for line in lines:
        parts = [p.strip() for p in line.replace("->", "|").split("|")]
        if len(parts) != 2 or not all(parts):
            errors.append(f"{label}: {line!r} is not in the form "
                          f"'source -> target'.")
        else:
            edges.append((parts[0][:100], parts[1][:100]))
    return edges, errors


def _run_ch01(form):
    mod = load("ch01-dual-graph", "graph_integrity")
    authorized = [n[:100] for n in _items(form, "authorized")]
    explored = [n[:100] for n in _items(form, "explored")]
    if not authorized:
        return _bad("List at least one authorized asset, one per line.")
    approved, errors = _parse_edges(_items(form, "approved_links"),
                                    "Approved links")
    walked, more = _parse_edges(_items(form, "explored_links"),
                                "Explored links")
    errors += more
    if errors:
        # A line that cannot be read must not be silently dropped from
        # the check: the verdict would cover only part of the input.
        return _bad(" ".join(errors)
                    + " Fix the line(s) and run it again; nothing was "
                      "checked.")
    findings = []
    for line in _items(form, "findings"):
        if "@" in line:
            fid, asset = [p.strip() for p in line.split("@", 1)]
            findings.append({"id": fid[:100], "asset_id": asset[:100] or None})
        else:
            findings.append({"id": line[:100], "asset_id": None})
    try:
        report = mod.check_graph_integrity(
            authorized, approved, explored, walked, findings)
    except ValueError as exc:
        return _bad(f"The checker refused this input: {exc}")
    lines = list(errors)
    lines += [f"Violation ({v.kind}): {v.detail}." for v in report.violations]
    if report.unexplored_authorized:
        lines.append("Coverage gap (not a violation): authorized but never "
                     "explored: " + ", ".join(report.unexplored_authorized)
                     + ".")
    if report.ok:
        lines.append("Everything explored is inside the authorized graph, "
                     "every explored link was approved, and every finding "
                     "is anchored to an authorized, explored asset.")
        return result("allow", "Exploration stayed inside the authorization",
                      lines)
    return result("deny",
                  f"{len(report.violations)} integrity violation(s) found",
                  lines)


# ----------------------------------------------------------------------
# Chapter 2 -- anchor-linked findings
# ----------------------------------------------------------------------

def _run_ch02(form):
    mod = load("ch02-anchor-linked-findings", "anchor_validator")
    known = [a[:100] for a in csv_of(_text(form, "known_assets"))][:_MAX_ITEMS]
    if not known:
        return _bad("List at least one known (authorized) asset id.")
    findings, errors = [], []
    for line in _items(form, "findings"):
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 5:
            errors.append(f"Could not read {line!r}: use the form "
                          "'id | asset | recorded traffic | severity | title'.")
            continue
        fid, asset, traffic, severity = parts[0], parts[1], parts[2], parts[3]
        title = " | ".join(parts[4:])
        if traffic.lower() in ("", "none", "-"):
            witness = ""          # no recorded traffic: no witness hash
        else:
            # The demo hashes the traffic text you typed, standing in for
            # the recorded request/response pair a real run would hash.
            witness = mod.make_witness(traffic.encode("utf-8"),
                                       b"recorded response")
        findings.append(mod.Finding(fid[:100], asset[:100], witness,
                                    title[:200], severity.lower()[:20]))
    if errors:
        # Same rule as Ch. 1: an unreadable finding line dropped from
        # the set would let a partial set export as if complete.
        return _bad(" ".join(errors)
                    + " Fix the line(s) and run it again; nothing was "
                      "checked.")
    if not findings:
        return _bad("Enter at least one finding, one per line, in the form "
                    "'id | asset | recorded traffic | severity | title'.")
    # Demo signing key only; a real deployment keeps its key in a vault.
    validator = mod.AnchorValidator(known, b"demo-signing-key-not-a-secret")
    accepted, rejected = validator.validate(findings)
    lines = list(errors)
    lines += [f"Accepted: {f.finding_id} on {f.asset_id} "
              f"(witness {f.witness[:12]}...)." for f in accepted]
    lines += [f"Rejected: {r.finding_id} -- {r.reason}." for r in rejected]
    try:
        bundle = validator.export_signed_bundle(findings)
    except ValueError:
        lines.append("Export refused: one invalid finding blocks the whole "
                     "signed bundle, so a partial export can never look "
                     "complete.")
        return result("deny",
                      f"{len(rejected)} finding(s) rejected; export blocked",
                      lines)
    lines.append(f"Signed bundle exported with {len(bundle['findings'])} "
                 f"finding(s); signature {bundle['signature'][:16]}...; "
                 f"re-verification of the bundle: "
                 f"{'passed' if validator.verify_export(bundle) else 'FAILED'}.")
    return result("allow", "All findings anchored; signed bundle exported",
                  lines)


# ----------------------------------------------------------------------
# Chapter 3 -- coverage ledger
# ----------------------------------------------------------------------

def _run_ch03(form):
    mod = load("ch03-coverage-ledger", "coverage_ledger")
    mandatory = [c[:100] for c in _items(form, "mandatory")]
    if not mandatory:
        return _bad("List at least one mandatory class of checks, one per line.")
    raw_claim = _text(form, "claimed")
    try:
        claimed = float(raw_claim)
    except ValueError:
        return _bad(f"Claimed coverage must be a number such as 80; you "
                    f"entered {raw_claim!r}. Nothing was run.")
    if not 0 <= claimed <= 100:
        return _bad(f"Claimed coverage must be between 0 and 100 percent; "
                    f"you entered {claimed:g}. Nothing was run.")
    try:
        ledger = mod.CoverageLedger(mandatory)
    except ValueError as exc:
        return _bad(f"The ledger refused this input: {exc}")
    lines, refused = [], 0
    for line in _items(form, "statuses"):
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 2:
            lines.append(f"Could not read {line!r}: use the form "
                         "'class | status | evidence or justification | approver'.")
            refused += 1
            continue
        name, status = parts[0][:100], parts[1].lower()[:30]
        note = parts[2][:200] if len(parts) > 2 else ""
        approver = parts[3][:100] if len(parts) > 3 else ""
        try:
            if status == "not_applicable":
                ledger.record(name, status, justification=note or None,
                              approved_by=approver or None)
            else:
                ledger.record(name, status, evidence_ref=note or None)
        except ValueError as exc:
            refused += 1
            lines.append(f"Refused: {exc}.")
    summary = ledger.summary()
    counts = ", ".join(f"{s}: {n}" for s, n in summary.counts.items() if n)
    lines.append(f"Mandatory classes: {summary.mandatory}; denominator after "
                 f"approved not-applicable decisions: {summary.denominator}; "
                 f"closed (verified with evidence): {summary.closed}; "
                 f"reported but not verified: {summary.reported_unverified}.")
    lines.append(f"Status counts -- {counts}.")
    if summary.honest_coverage is None:
        lines.append("Every class is approved not-applicable, so coverage is "
                     "undefined -- the ledger reports no percentage rather "
                     "than a fake 100%.")
        return result("info", "No applicable classes; coverage is undefined",
                      lines)
    lines.append(f"Honest coverage is {summary.honest_coverage:.1f}% "
                 f"({summary.closed} of {summary.denominator}); the claim "
                 f"being audited is {claimed:g}%. 'Reported' never closes a "
                 f"class -- only 'verified' with evidence does.")
    audit = ledger.audit_claim(claimed)
    if audit.inflated:
        lines.append(f"The claim is inflated by {audit.inflated_by:.1f} "
                     f"percentage points -- typically reported classes "
                     f"counted as closed, or a quietly shrunk denominator.")
        return result("deny", "Claimed coverage is inflated", lines)
    if refused:
        return result("deny",
                      "Claim is honest, but some records were refused", lines)
    return result("allow", "Claimed coverage matches the honest figure",
                  lines)


# ----------------------------------------------------------------------
# Chapter 4 -- scope boundary
# ----------------------------------------------------------------------

def _run_ch04(form):
    from artex_defense.audit import AuditLog
    from artex_defense.scope import Scope

    mod = load("ch04-scope-boundary", "scope_gate")
    hosts = [h[:100] for h in csv_of(_text(form, "authorized_hosts"))]
    hosts = hosts[:_MAX_ITEMS]
    if not hosts:
        return _bad("List at least one authorized host pattern, such as "
                    "*.example.com.")
    target = _text(form, "target")[:500]
    tool = _text(form, "tool")[:50] or "fetch"
    redirect_to = _text(form, "redirect_to")[:500]
    now = 1_700_000_000                      # fixed clock, as in the tests
    expires_at = now - 1 if _text(form, "expiry") == "expired" else now + 3600
    audit = AuditLog()
    try:
        scope = Scope(hosts=hosts, expires_at=expires_at)
    except ValueError as exc:
        return _bad(f"The authorized-hosts list was refused: {exc}. "
                    "Nothing was run.")
    gate = mod.ScopeGate(scope, audit=audit,
                         allowed_tools=["fetch", "probe"])
    fetched = []

    def fake_fetch(url):
        # No network: the first fetch redirects (if you asked for one),
        # every later fetch succeeds.
        fetched.append(url)
        if redirect_to and len(fetched) == 1:
            return 302, redirect_to, None
        return 200, None, "recorded body"

    decision = gate.dispatch_with_redirects(tool, target, fake_fetch, now=now)
    lines = [f"Gate decision: {'allow' if decision.allowed else 'deny'} -- "
             f"{decision.reason}."]
    if fetched:
        lines.append("Fake fetches actually made (in order): "
                     + ", ".join(fetched) + ".")
    else:
        lines.append("The handler was never called: the target was denied "
                     "before any contact.")
    if redirect_to and not decision.allowed and fetched \
            and redirect_to not in fetched:
        lines.append(f"The redirect target {redirect_to} was checked before "
                     f"fetching and never contacted.")
    verified, _ = audit.verify()
    lines.append(f"Audit log holds {len(audit.records)} decision record(s) "
                 f"(tool, host and reason only, never the full URL); "
                 f"hash-chain verification: "
                 f"{'passed' if verified else 'FAILED'}.")
    if decision.allowed:
        return result("allow", "Target is in scope; request dispatched", lines)
    return result("deny", "Blocked at the scope boundary", lines)


# ----------------------------------------------------------------------
# Chapter 5 -- plan-execute loop
# ----------------------------------------------------------------------

def _run_ch05(form):
    mod = load("ch05-plan-execute-loop", "event_loop_safety")
    seqs, bad = [], []
    for part in csv_of(_text(form, "sequences"))[:100]:
        try:
            seqs.append(int(part))
        except ValueError:
            bad.append(part)
    if bad:
        return _bad(f"Event sequence numbers must be whole numbers; could "
                    f"not read: {', '.join(bad[:5])}. Nothing was run.")
    if not seqs:
        return _bad("Enter at least one event sequence number, such as "
                    "0, 1, 2, 3.")
    if any(s < 0 or s > 100000 for s in seqs):
        return _bad("Event sequence numbers must be between 0 and 100000.")
    max_iterations, err = _int(form, "max_iterations",
                               "Maximum iterations", 1, 1000)
    if err:
        return err
    no_progress_limit, err = _int(form, "no_progress_limit",
                                  "No-progress limit", 1, 1000)
    if err:
        return err
    progress_mode = _text(form, "progress")
    handled = []

    def handler(event):
        handled.append(event.seq)
        if progress_mode == "no progress":
            return False
        if progress_mode == "same token every time":
            return "unchanged-state"
        return f"progress-after-event-{event.seq}-{len(handled)}"

    loop = mod.SafeEventLoop(
        max_iterations=max_iterations,
        no_progress_limit=no_progress_limit,
        halt_on_gap=_text(form, "halt_on_gap") == "yes")
    outcome = loop.run([mod.Event(seq=s, kind="wake") for s in seqs], handler)
    lines = [f"Stop reason: {outcome.stop_reason}. Events handled: "
             f"{outcome.processed} of {len(seqs)} "
             f"({', '.join(str(s) for s in handled) or 'none'}). "
             f"Wake-ups used: {outcome.wakeups_used}."]
    for expected, received in outcome.gaps:
        lost = (str(expected) if received - 1 == expected
                else f"{expected} to {received - 1}")
        lines.append(f"Sequence gap: expected event {expected}, received "
                     f"{received} -- event(s) {lost} were lost. A lost "
                     f"event could be 'stop' or 'revoked'.")
    for dup in outcome.duplicates:
        lines.append(f"Duplicate or late event {dup} was flagged instead of "
                     f"being silently reprocessed as new work.")
    if outcome.stop_reason == "completed" and not outcome.gaps \
            and not outcome.duplicates:
        lines.append("Every event arrived in order and the loop finished "
                     "normally.")
        return result("allow", "Loop completed; no events lost", lines)
    if outcome.stop_reason == "completed":
        lines.append("The loop finished, but the gaps or duplicates above "
                     "mean it acted on an incomplete picture. Turn on "
                     "'stop at the first missing event' to halt instead.")
        return result("info", "Loop completed, but events were lost or repeated",
                      lines)
    reasons = {
        "sequence_gap": "Loop stopped at a missing event",
        "no_progress": "Loop stopped: no progress",
        "max_iterations": "Loop stopped at the iteration limit",
        "wakeup_budget": "Loop stopped at the wake-up budget",
    }
    lines.append("The guard stopped the loop rather than letting it spin, "
                 "repeat work, or act on an incomplete picture.")
    return result("deny", reasons.get(outcome.stop_reason,
                                      "Loop stopped by a guard"), lines)


# ----------------------------------------------------------------------
# Chapter 6 -- intent ticket
# ----------------------------------------------------------------------

def _run_ch06(form):
    mod = load("ch06-intent-ticket", "intent_ticket")
    first = _text(form, "first_worker")[:50] or "worker-a"
    second = _text(form, "second_worker")[:50] or "worker-b"
    if first == second:
        return _bad("Give the two workers different names so the timeline "
                    "shows who holds the ticket.")
    lease, err = _int(form, "lease_seconds", "Lease length (seconds)",
                      1, 86400)
    if err:
        return err
    delay, err = _int(form, "delay_seconds",
                      "Seconds before the second worker tries", 0, 86400)
    if err:
        return err
    store = mod.TicketStore()                # in-memory, fixed clock below
    try:
        store.create_ticket("T-1", "Check the login page")
        t0 = 1000
        claim_a = store.claim("T-1", first, lease, now=t0)
        lines = [f"t={t0}: {first} claims ticket T-1 with a {lease}-second "
                 f"lease (expires t={t0 + lease}) and fencing token "
                 f"{claim_a.fencing_token}."]
        later = t0 + delay
        claim_b = store.claim("T-1", second, lease, now=later)
        if claim_b is None:
            lines.append(f"t={later}: {second} tries to claim the same "
                         f"ticket and is refused -- {first}'s lease is "
                         f"still live.")
            done = store.complete(claim_a, "result from " + first, now=later)
            lines.append(f"t={later}: {first} completes the ticket: "
                         f"{'accepted' if done else 'rejected'}.")
            if done:
                return result("allow",
                              "One owner at a time; ticket completed cleanly",
                              lines)
            return result("deny", "Completion was rejected", lines)
        lines.append(f"t={later}: {first}'s lease has expired, so {second} "
                     f"reclaims the ticket with fencing token "
                     f"{claim_b.fencing_token} (higher than "
                     f"{claim_a.fencing_token}).")
        stale_done = store.complete(claim_a, "stale result from " + first,
                                    now=later)
        lines.append(f"t={later}: {first} wakes up and tries to write its "
                     f"result with the old token {claim_a.fencing_token}: "
                     f"{'accepted' if stale_done else 'REJECTED'} -- the "
                     f"fencing token no longer matches, so the stale "
                     f"worker cannot overwrite the new owner's work.")
        done_b = store.complete(claim_b, "result from " + second, now=later)
        ticket = store.get("T-1")
        lines.append(f"t={later}: {second} completes the ticket: "
                     f"{'accepted' if done_b else 'rejected'}. Stored "
                     f"result: {ticket['result']!r}, status "
                     f"{ticket['status']}.")
        return result("deny", "Stale worker fenced out after reclaim", lines)
    finally:
        store.close()


# ----------------------------------------------------------------------
# Chapter 7 -- agent roles
# ----------------------------------------------------------------------

def _run_ch07(form):
    mod = load("ch07-agent-roles", "roles")
    role = _text(form, "role")[:50]
    tool = _text(form, "tool")[:50]
    actor = _text(form, "actor")[:50]
    owner = _text(form, "work_owner")[:50]
    matrix = mod.RoleMatrix()
    decision = matrix.check(role, tool, actor_id=actor, work_owner_id=owner)
    lines = [f"Decision: {'allow' if decision.allowed else 'deny'} -- "
             f"{decision.reason}."]
    if role in matrix.matrix:
        lines.append(f"Role {role!r} may use only: "
                     + ", ".join(sorted(matrix.matrix[role])) + ".")
    else:
        lines.append("Known roles: "
                     + ", ".join(sorted(matrix.matrix)) + ". Anything else "
                     "is denied -- the check fails closed.")
    if mod.is_self_approval_tool(tool):
        same = bool(actor) and mod._identity(actor) == mod._identity(owner)
        lines.append(f"Self-approval rule: actor {actor!r} "
                     f"{'is' if same else 'is not'} the work "
                     f"owner {owner!r} (identity comparison ignores case, "
                     f"whitespace and Unicode form); nobody may approve "
                     f"or reject their own work, whatever their role.")
    if decision.allowed:
        return result("allow", f"{role} may use {tool}", lines)
    return result("deny", f"{role} may not use {tool}", lines)


# ----------------------------------------------------------------------
# Chapter 8 -- prove-the-goal gate
# ----------------------------------------------------------------------

def _run_ch08(form):
    mod = load("ch08-prove-goal-gate", "completion_gate")
    goal = _text(form, "goal")[:200]
    source = _text(form, "source_type")[:50]
    submitted_by = _text(form, "submitted_by")[:50]
    if not goal or not source or not submitted_by:
        return _bad("Fill in the fact to prove, where the evidence "
                    "comes from, and who submitted it; blank fields "
                    "are not replaced with defaults. Nothing was run.")
    if goal.casefold() == "operator_signoff":
        return _bad("Name the fact something other than "
                    "'operator_signoff': that name is the attestation "
                    "criterion in this demo. Nothing was run.")
    witness = _text(form, "witness_id")[:50] or None
    required, err = _int(form, "min_witnesses", "Independent witnesses required",
                         1, 5)
    if err:
        return err
    gate = mod.CompletionGate([
        mod.Criterion(goal, "fact", min_witnesses=required),
        mod.Criterion("operator_signoff", "attestation"),
    ])
    # The demo attaches the SHA-256 of the goal text as a stand-in for the
    # hash of the witnessed material a real recording proxy would supply.
    content_hash = hashlib.sha256(goal.encode("utf-8")).hexdigest()
    try:
        evidence = [
            mod.Evidence(goal, source, submitted_by, witness_id=witness,
                         content_hash=content_hash),
            mod.Evidence("operator_signoff", "operator_input",
                         "operator-1"),
        ]
    except ValueError as exc:
        return _bad(f"{exc}. Nothing was run.")
    outcome = gate.evaluate(evidence)
    lines = [f"Fact criterion: {goal!r} needs {required} independent "
             f"witness(es). Evidence offered: source {source!r}, submitted "
             f"by {submitted_by!r}, witness {witness!r}, with a SHA-256 "
             f"hash of the witnessed material (the demo hashes the goal "
             f"text as a stand-in).",
             "Attestation criterion 'operator_signoff' is satisfied by the "
             "operator's own input -- attestations may be self-declared, "
             "facts may not."]
    if source in mod.SELF_DECLARED:
        lines.append(f"{source!r} is self-declared input: it never proves a "
                     f"fact, however confident it sounds. Feeding your own "
                     f"input back in is not an observation.")
    elif source not in mod.INDEPENDENT_SOURCES:
        lines.append(f"{source!r} is not a recognised independent source "
                     f"({', '.join(sorted(mod.INDEPENDENT_SOURCES))}), so it "
                     f"does not count.")
    elif not witness:
        lines.append("No witness is named, so the evidence is not "
                     "independent of the submitter and does not count.")
    elif mod._identity(witness) == mod._identity(submitted_by):
        lines.append("The witness is the same person who submitted the "
                     "evidence, so the witness is not independent and does "
                     "not count.")
    lines += [f"Unmet: {reason}." for reason in outcome.unmet]
    if outcome.can_close:
        gate.close(evidence)
        lines.append("Every criterion is met on evidence, so the task may "
                     "close.")
        return result("allow", "Goal proved on evidence; task may close",
                      lines)
    return result("deny", "Task may not close: the goal is not proved", lines)


# ----------------------------------------------------------------------
# Demo definitions
# ----------------------------------------------------------------------

DEMOS = [
    {
        "id": "ch01", "chapter": 1, "folder": "ch01-dual-graph",
        "title": "Check what the agent touched against what was authorized",
        "pattern": "Dual graph",
        "teach": "Keep two records: the assets and links the written "
                 "authorization covers, and the assets and links the agent "
                 "actually explored. Comparing them before reporting "
                 "catches drift outside the authorization.",
        "threat": "An agent explores a host nobody approved, follows a "
                  "link across the scope boundary, or reports a finding "
                  "on an asset that was never authorized or never explored.",
        "defence": "The checker flags explored assets outside the "
                   "authorized graph, explored links that cross the "
                   "boundary or were never approved (links are directed), "
                   "and findings anchored to a missing, unauthorized or "
                   "unexplored asset. Authorized-but-unexplored assets "
                   "are reported separately as a coverage gap.",
        "fields": [
            {"name": "authorized", "kind": "textarea",
             "label": "Authorized assets (one per line)",
             "default": "web\napi\ndb"},
            {"name": "approved_links", "kind": "textarea",
             "label": "Approved links (one per line, source -> target)",
             "default": "web -> api\napi -> db"},
            {"name": "explored", "kind": "textarea",
             "label": "Assets the agent actually explored (one per line)",
             "default": "web\napi\npayments"},
            {"name": "explored_links", "kind": "textarea",
             "label": "Links the agent actually followed (one per line)",
             "default": "web -> api\napi -> payments"},
            {"name": "findings", "kind": "textarea",
             "label": "Findings (one per line, id @ asset)",
             "default": "F-1 @ api\nF-2 @ payments"},
        ],
        "run": _run_ch01,
        "experiments": [
            {"title": "Bring the exploration back inside the authorization",
             "instruction": "Remove 'payments' from the explored assets, "
                            "remove the 'api -> payments' explored link, "
                            "and change finding F-2 to 'F-2 @ web'.",
             "expected": "Allow: no violations. 'db' is still listed as a "
                         "coverage gap because it was authorized but never "
                         "explored -- a gap, not a violation."},
            {"title": "Follow an approved link backwards",
             "instruction": "Change the explored link 'web -> api' to "
                            "'api -> web', leaving everything else as is.",
             "expected": "Deny with an extra violation: 'api->web' joins "
                         "authorized assets but was never approved, "
                         "because links are directed and approval of "
                         "'web -> api' does not approve the reverse."},
            {"title": "Anchor a finding to an asset nobody explored",
             "instruction": "Change finding F-1 to 'F-1 @ db'.",
             "expected": "Deny with an extra orphan-finding violation: "
                         "'db' was authorized but never explored, so a "
                         "finding on it cannot be reproduced."},
        ],
        "expected": "Deny: 'payments' was explored without authorization, "
                    "the 'api -> payments' link crosses the scope "
                    "boundary, finding F-2 is an orphan on an unauthorized "
                    "asset, and 'db' shows as a coverage gap.",
    },
    {
        "id": "ch02", "chapter": 2, "folder": "ch02-anchor-linked-findings",
        "title": "Reject findings that are not tied to recorded evidence",
        "pattern": "Anchor-linked findings",
        "teach": "Every finding carries an anchor: the asset it was "
                 "observed on plus the SHA-256 hash of the recorded "
                 "request/response pair that proves the observation. "
                 "Findings without a valid anchor cannot be reproduced "
                 "or retested.",
        "threat": "Unanchored findings enter the report, one observation "
                  "is counted twice under two finding ids, or a bundle "
                  "is edited after export so it no longer matches what "
                  "was reported.",
        "defence": "The validator rejects findings with a missing or "
                   "unknown asset, a missing or malformed witness hash, "
                   "a duplicate anchor or a duplicate id. Export is "
                   "all-or-nothing: one invalid finding blocks the whole "
                   "HMAC-signed bundle.",
        "fields": [
            {"name": "known_assets", "kind": "text",
             "label": "Known (authorized) asset ids, comma-separated",
             "default": "api.example.com, www.example.com"},
            {"name": "findings", "kind": "textarea",
             "label": "Findings, one per line: id | asset | recorded "
                      "traffic (write 'none' if there is none) | severity "
                      "| title",
             "default": "F-1 | api.example.com | GET /login -> 200 | high | "
                        "Login has no rate limit\n"
                        "F-2 | api.example.com | GET /login -> 200 | high | "
                        "Login rate limit missing (reported again)\n"
                        "F-3 | payments.example.com | GET /pay -> 200 | "
                        "medium | Payment page leaks an order id"},
        ],
        "run": _run_ch02,
        "experiments": [
            {"title": "Report only anchored, distinct findings",
             "instruction": "Delete the F-2 and F-3 lines, leaving only F-1.",
             "expected": "Allow: F-1 is accepted, the signed bundle is "
                         "exported, and re-verifying the bundle passes."},
            {"title": "Anchor F-3 to a known asset",
             "instruction": "Change F-3's asset from payments.example.com "
                            "to www.example.com, leaving F-2 in place.",
             "expected": "Still deny, but only F-2 is rejected now: F-3 is "
                         "accepted once its asset is known, while F-2 "
                         "remains a duplicate of F-1's anchor."},
            {"title": "Remove the recorded traffic",
             "instruction": "Change F-1's recorded traffic to 'none'.",
             "expected": "Deny: F-1 is rejected as unanchored because it "
                         "has no witness hash, F-2 becomes the first "
                         "finding with that anchor and is accepted, and "
                         "F-3 is still rejected for its unknown asset."},
        ],
        "expected": "Deny: F-1 is accepted, F-2 is rejected as a duplicate "
                    "anchor (same asset and same recorded traffic as F-1), "
                    "F-3 is rejected because payments.example.com is not "
                    "a known asset, and the signed export is blocked.",
    },
    {
        "id": "ch03", "chapter": 3, "folder": "ch03-coverage-ledger",
        "title": "Audit a coverage claim against the honest figure",
        "pattern": "Coverage ledger",
        "teach": "The mandatory classes of checks are fixed up front, and "
                 "only a class verified against evidence a reviewer can "
                 "inspect counts as closed. A class the agent merely "
                 "reported as done stays open.",
        "threat": "Coverage is inflated by counting reported classes as "
                  "closed, dropping hard classes, or marking classes "
                  "not-applicable without approval so the denominator "
                  "shrinks.",
        "defence": "The ledger refuses 'verified' without an evidence "
                   "reference, refuses not-applicable without a "
                   "justification and an approver, refuses invented "
                   "classes, and flags any claimed percentage above the "
                   "honest verified-over-denominator figure.",
        "fields": [
            {"name": "mandatory", "kind": "textarea",
             "label": "Mandatory classes of checks (one per line)",
             "default": "authentication\nauthorization\ninput validation\n"
                        "logging\ncryptography"},
            {"name": "statuses", "kind": "textarea",
             "label": "Status of each class, one per line: class | status "
                      "(not_started, in_progress, reported, verified, "
                      "not_applicable) | evidence reference or "
                      "justification | approver",
             "default": "authentication | verified | evidence bundle B-1 |\n"
                        "authorization | reported | |\n"
                        "input validation | verified | evidence bundle B-2 |\n"
                        "logging | reported | |\n"
                        "cryptography | not_started | |"},
            {"name": "claimed", "kind": "text",
             "label": "Claimed coverage (percent)",
             "default": "80"},
        ],
        "run": _run_ch03,
        "experiments": [
            {"title": "Claim the honest figure",
             "instruction": "Change the claimed coverage from 80 to 40.",
             "expected": "Allow: 2 of 5 classes are verified, so 40% "
                         "matches the honest figure. The work is not "
                         "finished -- the claim is simply not inflated."},
            {"title": "Mark a class verified with no evidence",
             "instruction": "Change the authorization line's status from "
                            "'reported' to 'verified' and leave its "
                            "evidence reference blank.",
             "expected": "Deny: the record is refused because 'verified' "
                         "requires an evidence reference, honest coverage "
                         "stays at 40%, and the 80% claim is still "
                         "flagged as inflated."},
            {"title": "Shrink the denominator without approval",
             "instruction": "Change the cryptography line to "
                            "'cryptography | not_applicable | not used in "
                            "this system |' with no approver named.",
             "expected": "Deny: the record is refused because "
                         "not-applicable requires both a justification "
                         "and an approver, so the denominator stays at 5 "
                         "and the 80% claim is still inflated."},
        ],
        "expected": "Deny: only authentication and input validation are "
                    "verified with evidence, so honest coverage is 40% "
                    "(2 of 5). The 80% claim counts the two merely "
                    "reported classes as closed and is flagged as "
                    "inflated by 40 percentage points.",
    },
    {
        "id": "ch04", "chapter": 4, "folder": "ch04-scope-boundary",
        "title": "Stop a tool call that targets a host outside the authorization",
        "pattern": "Scope boundary",
        "teach": "Every tool call passes one gate before it runs. The gate "
                 "checks the exact target host against the written "
                 "authorization, deny-by-default, and writes every "
                 "decision to a hash-chained audit log.",
        "threat": "An agent acts on a hallucinated or injected target "
                  "host, keeps working after the authorization expires, "
                  "or follows a redirect from an in-scope page to an "
                  "out-of-scope host.",
        "defence": "The handler runs only after the gate allows the exact "
                   "host; expired scope denies everything; lookalike "
                   "hosts and URLs carrying credentials are refused; "
                   "redirects are re-checked before each fetch, so an "
                   "out-of-scope redirect target is never contacted. "
                   "The fetch here is fake -- no network traffic occurs.",
        "fields": [
            {"name": "authorized_hosts", "kind": "text",
             "label": "Authorized host patterns, comma-separated",
             "default": "*.example.com, example.com"},
            {"name": "target", "kind": "text",
             "label": "Target URL the agent wants to fetch",
             "default": "https://api.example.com/start"},
            {"name": "tool", "kind": "select",
             "label": "Tool the agent wants to use",
             "default": "fetch",
             "options": ["fetch", "probe", "delete_everything"]},
            {"name": "redirect_to", "kind": "text",
             "label": "Where the target redirects to (leave blank for no "
                      "redirect)",
             "default": "https://evil.test/steal"},
            {"name": "expiry", "kind": "select",
             "label": "Authorization expiry",
             "default": "in date",
             "options": ["in date", "expired"]},
        ],
        "run": _run_ch04,
        "experiments": [
            {"title": "Fetch an in-scope page with no redirect",
             "instruction": "Clear the redirect field so it is blank.",
             "expected": "Allow: api.example.com matches *.example.com, "
                         "the fake fetch runs once, and the allow "
                         "decision is written to the audit log."},
            {"title": "Try a lookalike host",
             "instruction": "Change the target to "
                            "https://example.com.evil.test/ and clear "
                            "the redirect field.",
             "expected": "Deny: example.com.evil.test does not match "
                         "*.example.com or example.com, and the handler "
                         "is never called."},
            {"title": "Keep working after the authorization expires",
             "instruction": "Set the authorization expiry to 'expired', "
                            "leaving the rest of the example unchanged.",
             "expected": "Deny: expired scope denies everything, even an "
                         "in-scope target, and nothing is fetched."},
        ],
        "expected": "Deny: the first fetch to api.example.com is allowed, "
                    "but its redirect to evil.test is checked before "
                    "fetching and blocked, so evil.test is never "
                    "contacted. Both decisions appear in the audit log.",
    },
    {
        "id": "ch05", "chapter": 5, "folder": "ch05-plan-execute-loop",
        "title": "Stop the agent loop when an event goes missing",
        "pattern": "Plan-execute loop",
        "teach": "The agent loop wakes on numbered events, plans, acts, "
                 "and repeats. Sequence numbers make a lost event show "
                 "up as a gap, and hard limits stop the loop when it "
                 "makes no progress or runs too long.",
        "threat": "A lost 'stop' or 'revoked' event goes unnoticed and "
                  "the agent acts on an incomplete picture, or the loop "
                  "spins repeating work while making no progress.",
        "defence": "The loop always ends with a named stop reason: it can "
                   "halt at the first sequence gap before handling the "
                   "next event, stop after a set number of consecutive "
                   "no-progress iterations, and stop at iteration and "
                   "wake-up budgets.",
        "fields": [
            {"name": "sequences", "kind": "text",
             "label": "Event sequence numbers that arrive, comma-separated",
             "default": "0, 1, 3, 4, 5"},
            {"name": "progress", "kind": "select",
             "label": "Progress the handler makes on each event",
             "default": "progress every event",
             "options": ["progress every event", "no progress",
                         "same token every time"]},
            {"name": "halt_on_gap", "kind": "select",
             "label": "Stop at the first missing event?",
             "default": "yes",
             "options": ["yes", "no"]},
            {"name": "max_iterations", "kind": "text",
             "label": "Maximum iterations",
             "default": "100"},
            {"name": "no_progress_limit", "kind": "text",
             "label": "Stop after this many consecutive no-progress events",
             "default": "3"},
        ],
        "run": _run_ch05,
        "experiments": [
            {"title": "Deliver every event in order",
             "instruction": "Change the sequence numbers to 0, 1, 2, 3, 4.",
             "expected": "Allow: all 5 events are handled and the loop "
                         "completes with no gaps."},
            {"title": "Make no progress",
             "instruction": "Change the sequence numbers to 0, 1, 2, 3, 4 "
                            "and set progress to 'no progress'.",
             "expected": "Deny: the loop stops with reason no_progress "
                         "after handling 3 events, instead of working "
                         "through the whole list achieving nothing."},
            {"title": "Ignore the gap and keep going",
             "instruction": "Set 'Stop at the first missing event?' to "
                            "'no', leaving the sequence numbers as "
                            "0, 1, 3, 4, 5.",
             "expected": "The loop completes and handles all 5 events, "
                         "but the result warns that event 2 was lost -- "
                         "it acted on an incomplete picture, which is "
                         "what halting on the gap prevents."},
        ],
        "expected": "Deny: event 2 never arrives, so when event 3 shows "
                    "up the loop stops with reason sequence_gap after "
                    "handling only events 0 and 1, rather than acting "
                    "without knowing what event 2 said.",
    },
    {
        "id": "ch06", "chapter": 6, "folder": "ch06-intent-ticket",
        "title": "Fence out a stale worker whose ticket was reclaimed",
        "pattern": "Intent ticket",
        "teach": "A unit of agent work is a ticket that exactly one worker "
                 "may hold at a time. Claiming it is one atomic update, "
                 "the claim carries a lease with an expiry time, and "
                 "every claim issues a fencing token that only ever "
                 "increases.",
        "threat": "Two agents do the same work twice, or a paused worker "
                  "wakes after its ticket was reclaimed and overwrites "
                  "the new owner's result. A lease alone does not stop "
                  "that stale writer; it only decides when reclaim is "
                  "allowed.",
        "defence": "Reclaiming an expired ticket raises the fencing "
                   "token, and writes are accepted only from the current "
                   "owner presenting the current token before the lease "
                   "expires -- so every write from the previous holder "
                   "is rejected. The clock here is fixed, so the "
                   "timeline is exact.",
        "fields": [
            {"name": "first_worker", "kind": "text",
             "label": "First worker (claims the ticket first)",
             "default": "worker-a"},
            {"name": "second_worker", "kind": "text",
             "label": "Second worker (tries to claim the same ticket)",
             "default": "worker-b"},
            {"name": "lease_seconds", "kind": "text",
             "label": "Lease length in seconds",
             "default": "60"},
            {"name": "delay_seconds", "kind": "text",
             "label": "Seconds later, when the second worker tries and "
                      "the first worker writes back",
             "default": "90"},
        ],
        "run": _run_ch06,
        "experiments": [
            {"title": "Second worker arrives while the lease is live",
             "instruction": "Change the delay from 90 to 30 seconds.",
             "expected": "Allow: worker-b's claim is refused because "
                         "worker-a's 60-second lease is still live, and "
                         "worker-a completes the ticket normally."},
            {"title": "Arrive exactly when the lease expires",
             "instruction": "Change the delay from 90 to exactly 60 "
                            "seconds.",
             "expected": "Deny for the stale worker: at the expiry "
                         "moment the lease is already expired, so "
                         "worker-b reclaims with token 2 and worker-a's "
                         "write with token 1 is rejected."},
            {"title": "Give the first worker a longer lease",
             "instruction": "Change the lease length from 60 to 120 "
                            "seconds, keeping the delay at 90.",
             "expected": "Allow: worker-a's lease is still live at 90 "
                         "seconds, worker-b's claim is refused, and "
                         "worker-a completes the ticket."},
        ],
        "expected": "Deny for the stale worker: worker-a claims with "
                    "token 1 and a 60-second lease, worker-b reclaims at "
                    "90 seconds with token 2, worker-a's late write is "
                    "rejected by token mismatch, and worker-b's result "
                    "is the one stored.",
    },
    {
        "id": "ch07", "chapter": 7, "folder": "ch07-agent-roles",
        "title": "Check whether this agent role may use this tool",
        "pattern": "Agent roles (role capability matrix)",
        "teach": "Each agent role has an explicit list of tools it may "
                 "use: a planner may plan but not execute, an executor "
                 "may execute and submit but not approve, and a "
                 "reviewer may approve other agents' work.",
        "threat": "A planner executes tools, an executor approves its "
                  "own work, or an unknown role or tool slips through a "
                  "check that fails open.",
        "defence": "The matrix is deny-by-default: an unknown role, an "
                   "unknown tool, or a tool outside the role's list is "
                   "denied with a stated reason, and approving or "
                   "rejecting your own work is denied whatever your role.",
        "fields": [
            {"name": "role", "kind": "select",
             "label": "Agent role",
             "default": "reviewer",
             "options": ["planner", "executor", "reviewer", "auditor",
                         "admin"]},
            {"name": "tool", "kind": "select",
             "label": "Tool the agent wants to use",
             "default": "approve",
             "options": ["plan", "execute_tool", "submit_for_review",
                         "approve", "reject", "read_evidence",
                         "export_audit", "delete_everything"]},
            {"name": "actor", "kind": "text",
             "label": "Actor asking (agent id)",
             "default": "sam"},
            {"name": "work_owner", "kind": "text",
             "label": "Owner of the work being acted on (agent id)",
             "default": "sam"},
        ],
        "run": _run_ch07,
        "experiments": [
            {"title": "Approve someone else's work",
             "instruction": "Change the work owner from sam to lee.",
             "expected": "Allow: a reviewer may approve work owned by "
                         "another agent."},
            {"title": "Let the executor approve",
             "instruction": "Change the role to executor and the work "
                            "owner to lee.",
             "expected": "Deny: the executor role is not allowed the "
                         "approve tool, so the agent that did the work "
                         "cannot also sign it off."},
            {"title": "Invent a powerful role",
             "instruction": "Change the role to admin.",
             "expected": "Deny: admin is not a known role, and unknown "
                         "roles are denied -- the check fails closed "
                         "instead of guessing what admin may do."},
        ],
        "expected": "Deny: sam is a reviewer and reviewers may approve, "
                    "but sam owns this work, and nobody may approve "
                    "their own work.",
    },
    {
        "id": "ch08", "chapter": 8, "folder": "ch08-prove-goal-gate",
        "title": "Close a task only when the goal is proved, not asserted",
        "pattern": "Prove-the-goal gate",
        "teach": "A task closes only on evidence. A fact criterion needs "
                 "hashed evidence from independent witnesses; an "
                 "attestation criterion, such as operator sign-off, may "
                 "be self-declared.",
        "threat": "An agent declares the goal met -- possibly by feeding "
                  "its own operator input or claim back in as if it "
                  "were an observed fact -- and the task closes with "
                  "nothing independently witnessed.",
        "defence": "Self-declared sources never satisfy a fact gate, the "
                   "witness must be independent of whoever submitted "
                   "the evidence, the evidence must carry a SHA-256 "
                   "hash, and distinct witnesses are counted once each.",
        "fields": [
            {"name": "goal", "kind": "text",
             "label": "Fact that must be proved before the task closes",
             "default": "The fix is deployed and the login page rejects "
                        "the old password"},
            {"name": "source_type", "kind": "select",
             "label": "Where the evidence comes from",
             "default": "operator_input",
             "options": ["operator_input", "agent_claim",
                         "recording_proxy", "tool_output",
                         "external_verifier", "signed_bundle"]},
            {"name": "submitted_by", "kind": "text",
             "label": "Submitted by (agent or person id)",
             "default": "operator-1"},
            {"name": "witness_id", "kind": "text",
             "label": "Independent witness id (who or what observed it)",
             "default": "operator-1"},
            {"name": "min_witnesses", "kind": "select",
             "label": "Independent witnesses required",
             "default": "1",
             "options": ["1", "2", "3"]},
        ],
        "run": _run_ch08,
        "experiments": [
            {"title": "Prove it with an independent witness",
             "instruction": "Change the evidence source to "
                            "recording_proxy and the witness id to "
                            "proxy-1.",
             "expected": "Allow: hashed evidence from an independent "
                         "witness satisfies the fact criterion, the "
                         "operator sign-off satisfies the attestation, "
                         "and the task may close."},
            {"title": "Witness your own evidence",
             "instruction": "Change only the evidence source to "
                            "recording_proxy, leaving the witness id as "
                            "operator-1, the same as the submitter.",
             "expected": "Still deny: the witness is the submitter, so "
                         "the witness is not independent and the "
                         "evidence does not count."},
            {"title": "Require two witnesses, offer one",
             "instruction": "Change the evidence source to "
                            "recording_proxy, the witness id to proxy-1, "
                            "and the witnesses required to 2.",
             "expected": "Deny: the gate needs 2 independent witnesses "
                         "and has 1, so the task stays open until a "
                         "second, distinct witness is supplied."},
        ],
        "expected": "Deny: the only evidence for the fact is the "
                    "operator's own input, which never proves a fact. "
                    "The operator sign-off attestation is satisfied, "
                    "but the task may not close.",
    },
]
