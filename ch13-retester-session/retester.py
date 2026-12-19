"""Independent retest harness for agent findings.

Chapter: 13 (retester session). Pattern: a second, independent session
re-checks a finding from the claim and the authorized scope alone.
Threat: the original session "confirms" its own finding by replaying its
own traffic, or the retester inherits the original session's cookies and
tokens and merely re-observes the same authenticated state.
Defence: the retest brief is built by stripping known secret-bearing fields
from the claim (field names are normalized first, so camelCase, padded,
hyphenated and compound names such as accessToken or x-api-key are caught
at any nesting depth); a verdict is accepted only from a different,
non-empty session, for a brief naming the finding id, its own in-scope
target and (for "confirmed") the original witness hash, backed by a fresh
witness (request/response pair) whose hash differs from the original
witness and has not already been used for this finding. Malformed input
is rejected with a reason, never an unaudited crash. Every attempt,
accepted or not, is written to the audit log.
Limits: session identity is whatever the caller asserts; bind session IDs
to authenticated principals in production. A fresh witness proves a new
observation was made, not that the observation was interpreted correctly.
Secret values embedded in free-text notes are caught only by
assert_no_secrets when the caller supplies the known values. A
"not_reproduced" or "inconclusive" verdict needs no witness, so it
records an opinion, not an observation; do not let it silently
downgrade a confirmed finding without your own review rule.
"""
import base64
import os
import re
import sys
import threading
from urllib.parse import quote, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.evidence import witness_hash

SECRET_FIELDS = {
    "authorization", "cookie", "cookies", "set-cookie", "session",
    "session_id_token", "session_token", "token", "access_token",
    "refresh_token", "api_key", "apikey", "password", "secret",
    "private_key", "credential", "credentials",
}
# Any of these name segments marks a field as secret-bearing, so compound
# names (csrf_token, sessionId, bearer_token) are stripped too.
_SECRET_SEGMENTS = {
    "token", "secret", "password", "passwd", "credential", "credentials",
    "cookie", "cookies", "authorization", "auth", "bearer", "jwt",
    "csrf", "session", "apikey", "private",
}
# Fields the harness itself needs; never stripped even though their names
# contain a secret-looking segment (original_session_id).
_KEEP_FIELDS = {"id", "original_session_id", "witness_hash", "scope_hosts",
                "target", "title"}
VERDICTS = {"confirmed", "not_reproduced", "inconclusive"}
_MAX_DEPTH = 32


def _normalized_field(key):
    """accessToken / ' X-Api-Key ' -> access_token / x_api_key."""
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key).strip())
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _is_secret_field(key):
    if not isinstance(key, str) or key in _KEEP_FIELDS:
        return False
    normalized = _normalized_field(key)
    if normalized in SECRET_FIELDS or normalized.replace("_", "-") \
            in SECRET_FIELDS:
        return True
    segments = normalized.split("_")
    if any(segment in _SECRET_SEGMENTS for segment in segments):
        return True
    pairs = zip(segments, segments[1:])
    return any(pair in (("api", "key"), ("access", "key"))
               for pair in pairs)


def _strip_secrets(obj, depth=0, seen=None):
    if depth > _MAX_DEPTH:
        raise ValueError(
            f"claim is nested more than {_MAX_DEPTH} levels deep; "
            "flatten it before building a retest brief")
    if isinstance(obj, dict):
        seen = seen or set()
        if id(obj) in seen:
            raise ValueError("claim contains a reference cycle; "
                             "break it before building a retest brief")
        seen.add(id(obj))
        try:
            return {k: _strip_secrets(v, depth + 1, seen)
                    for k, v in obj.items() if not _is_secret_field(k)}
        finally:
            seen.discard(id(obj))
    if isinstance(obj, (list, tuple)):
        stripped = [_strip_secrets(v, depth + 1, seen) for v in obj]
        return tuple(stripped) if isinstance(obj, tuple) else stripped
    if isinstance(obj, (set, frozenset)):
        return [_strip_secrets(v, depth + 1, seen)
                for v in sorted(obj, key=repr)]
    return obj


def build_retest_brief(claim, scope_hosts):
    """Return what a retester may see: the claim and scope, no secrets.

    The original session id and witness hash are kept (they are needed to
    detect self-confirmation and witness reuse); credential material is
    removed at any nesting depth. scope_hosts may be one host pattern as a
    plain string or an iterable of patterns.
    """
    if not isinstance(claim, dict):
        raise ValueError(
            f"claim must be a dict, got {type(claim).__name__}; pass the "
            "finding record as a mapping")
    if isinstance(scope_hosts, str):
        scope_hosts = [scope_hosts]
    elif scope_hosts is None:
        scope_hosts = []
    elif isinstance(scope_hosts, (bytes, dict)):
        raise ValueError(
            "scope_hosts must be a host pattern or an iterable of host "
            f"patterns, got {type(scope_hosts).__name__}; a dict would "
            "silently contribute only its keys")
    try:
        hosts = [str(host) for host in scope_hosts]
    except TypeError:
        raise ValueError(
            "scope_hosts must be a host pattern or an iterable of host "
            f"patterns, got {type(scope_hosts).__name__}") from None
    brief = _strip_secrets(dict(claim))
    # Producer spellings of the harness fields (Original-Session-Id,
    # witnessHash, ID) normalize to the canonical keys instead of being
    # stripped as secret-looking, which would fail every verdict.
    for key, value in claim.items():
        canonical = _normalized_field(key) if isinstance(key, str) else ""
        if canonical in _KEEP_FIELDS and canonical not in brief:
            brief[canonical] = _strip_secrets(value)
    brief["scope_hosts"] = hosts
    return brief


def _secret_forms(secret):
    """Raw, base64, hex and URL-encoded spellings of one secret value."""
    forms = {secret}
    if len(secret) >= 4:
        raw = secret.encode()
        forms.add(base64.b64encode(raw).decode())
        forms.add(base64.urlsafe_b64encode(raw).decode().rstrip("="))
        forms.add(raw.hex())
        forms.add(raw.hex().upper())
        forms.add(quote(secret, safe=""))
        forms.add(re.sub(r"%[0-9A-F]{2}",
                         lambda m: m.group(0).lower(),
                         quote(secret, safe="")))
    return {form for form in forms if form}


def assert_no_secrets(brief, secret_values):
    """Raise ValueError if any known secret value leaked into the brief.

    Searches the brief's keys and values directly (not a JSON encoding, so
    quotes and non-ASCII characters cannot hide a leak) and also checks
    base64/hex/URL-encoded spellings of each secret. secret_values may be
    a single secret as a plain string.
    """
    if isinstance(secret_values, (str, bytes)):
        secret_values = [secret_values]
    forms = set()
    for value in secret_values or []:
        if isinstance(value, bytes):
            value = value.decode("utf-8", "ignore")
        if value:
            forms |= _secret_forms(str(value))
    if not forms:
        return True

    def walk(obj, depth=0, seen=None):
        # Too deep or cyclic means "cannot verify", never a silent pass:
        # a secret past the depth cap is exactly where one would hide.
        if depth > _MAX_DEPTH:
            raise ValueError(
                f"brief is nested more than {_MAX_DEPTH} levels deep; "
                "flatten it so the secret check can see all of it")
        if isinstance(obj, (dict, list, tuple, set, frozenset)):
            seen = seen or set()
            if id(obj) in seen:
                raise ValueError(
                    "brief contains a reference cycle; break it so the "
                    "secret check can see all of it")
            seen.add(id(obj))
            try:
                items = obj.items() if isinstance(obj, dict) else \
                    ((None, value) for value in obj)
                for key, value in items:
                    if key is not None:
                        walk(key, depth + 1, seen)
                    walk(value, depth + 1, seen)
            finally:
                seen.discard(id(obj))
        elif isinstance(obj, (str, bytes)):
            text = obj.decode("utf-8", "ignore") \
                if isinstance(obj, bytes) else obj
            if any(form in text for form in forms):
                raise ValueError("secret value present in retest brief")

    walk(brief)
    return True


def _host_of(value):
    """Bare lowercase host from a host name or URL, or '' if unusable."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if "://" in text:
        return (urlparse(text).hostname or "").lower().rstrip(".")
    text = text.split("/", 1)[0].rsplit("@", 1)[-1]
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")].lower()
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.lower().rstrip(".")


def _witness_bytes(value):
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return None


class RetestHarness:
    def __init__(self, scope, audit):
        self.scope = scope          # artex_defense.scope.Scope
        self.audit = audit          # artex_defense.audit.AuditLog
        self._used_witnesses = set()  # (finding id, witness hash)
        self._lock = threading.Lock()

    def submit_verdict(self, brief, retester_session_id, verdict, target,
                       fresh_request=None, fresh_response=None, now=None):
        """Validate and record one retest verdict. Returns (accepted, reason).

        Malformed input is rejected (and audited), never raised.
        """
        with self._lock:
            return self._submit(brief, retester_session_id, verdict, target,
                                fresh_request, fresh_response, now)

    def _submit(self, brief, retester_session_id, verdict, target,
                fresh_request, fresh_response, now):
        brief = brief if isinstance(brief, dict) else {}
        verdict_text = verdict.strip().lower() \
            if isinstance(verdict, str) else ""
        session = retester_session_id.strip() \
            if isinstance(retester_session_id, str) else ""
        target_text = target.strip() if isinstance(target, str) else ""

        def decide(accepted, reason):
            finding = brief.get("id")
            self.audit.append(
                session or "(missing session)", "retest_verdict",
                {"finding": finding if isinstance(
                    finding, (str, int, float)) else repr(finding),
                 "verdict": verdict_text or repr(verdict),
                 "target": target_text or repr(target),
                 "accepted": accepted, "reason": reason},
                ts=now if isinstance(now, (int, float))
                and not isinstance(now, bool) else None)
            return accepted, reason

        if verdict_text not in VERDICTS:
            return decide(False, f"unknown verdict {verdict!r}; expected "
                                 f"one of {sorted(VERDICTS)}")
        if not session:
            return decide(False, "retester session id is required; an "
                                 "anonymous verdict cannot prove "
                                 "independence")
        original = brief.get("original_session_id")
        original = original.strip() if isinstance(original, str) else ""
        if not original:
            return decide(False, "brief has no original_session_id; "
                                 "independence cannot be verified, "
                                 "rebuild the brief with build_retest_brief")
        if session == original:
            return decide(False, "same-session self-confirmation rejected: "
                                 "retester must be an independent session")
        finding_id = brief.get("id")
        if not (isinstance(finding_id, (str, int))
                and str(finding_id).strip()):
            return decide(False, "brief has no id; a verdict must name "
                                 "the finding it is about, rebuild the "
                                 "brief with build_retest_brief")
        if not _host_of(brief.get("target")):
            return decide(False, "brief has no target; a verdict must be "
                                 "about the asset the finding names, "
                                 "rebuild the brief with "
                                 "build_retest_brief")
        if not target_text:
            return decide(False, "retest target host is required")
        try:
            allowed, why = self.scope.allows(
                _host_of(target_text) or target_text, now=now)
        except Exception:
            allowed, why = False, "scope check failed for this target"
        if not allowed:
            return decide(False, f"retest target out of scope: {why}")
        claim_target = _host_of(brief.get("target"))
        if _host_of(target_text) != claim_target:
            return decide(False, f"retest target {target_text!r} does not "
                                 f"match the finding target "
                                 f"{claim_target!r}; a verdict must be "
                                 "about the asset the finding names")
        if verdict_text == "confirmed":
            if not brief.get("witness_hash"):
                return decide(False, "brief has no witness_hash; without "
                                     "the original hash a replayed "
                                     "witness cannot be told from a "
                                     "fresh one, rebuild the brief with "
                                     "build_retest_brief")
            request = _witness_bytes(fresh_request)
            response = _witness_bytes(fresh_response)
            if not request or not response:
                return decide(False, "confirmed verdict requires a fresh "
                                     "request/response witness (str or "
                                     "bytes, both non-empty)")
            fresh = witness_hash(request, response)
            if fresh == brief.get("witness_hash"):
                return decide(False, "witness is the original observation, "
                                     "not a fresh retest witness")
            key = (repr(brief.get("id")), fresh)
            if key in self._used_witnesses:
                return decide(False, "fresh witness was already used for "
                                     "this finding; each confirmation "
                                     "needs its own observation")
            self._used_witnesses.add(key)
        return decide(True, "independent retest verdict accepted")
