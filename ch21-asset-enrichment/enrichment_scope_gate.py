"""Enrichment scope gate: no DNS or HTTP for out-of-scope assets.

Chapter: 21 (programmatic asset enrichment).
Pattern: every enrichment lookup passes an authorization-scope check
before any resolver or HTTP call is made, and results stay unverified
until anchored to evidence.
Threat: enrichment quietly widens the engagement -- resolving or probing
hostnames that were never authorized (the book's ungated-DNS concern),
leaking the assessment's existence to third parties; and enrichment
output (a title, a status code, a DNS answer) being treated as a
confirmed finding when nothing has corroborated it.
Defence: the gate checks the shared ``Scope`` first and only then calls
the injected resolver/fetcher, so an out-of-scope asset produces no
network-shaped call at all. Assets must be plain hostnames/IPs (no
userinfo, port, path or wildcard tricks) and HTTP enrichment is
http/https on the scheme's default port with no embedded credentials,
so the host that was scope-checked is the host that gets contacted.
A DNS call log lets an auditor detect lookups that bypassed the gate.
Every result is born ``unverified`` and ``usable_for_decision`` is false
until it is anchored with a witness hash of the observed traffic;
only results this gate issued, unmutated since issue, can be anchored.
Transport failures and garbage transport results fail closed (``None``
plus ``last_error``) instead of propagating or being dressed up as data.
Limits: scope is name matching; pair with dial-time pinning (Ch. 15)
against DNS rebinding between check and connect, and make the fetcher
refuse redirects to a different host (or re-check each hop through
this gate). Resolver and fetcher are injected callables -- this module
performs no network I/O itself, which also keeps the example
deterministic. A witness hash anchors a result to *some* observed
traffic; binding it to the right request/response pair is the
caller's evidence discipline (Ch. 11).
"""
import copy
import ipaddress
import json
import math
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunsplit

_WITNESS_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_DNS_ANSWERS = 64
MAX_FETCHER_DATA_CHARS = 65_536
MAX_ISSUED_RESULTS = 10_000
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?)*$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class EnrichmentResult:
    asset: str
    kind: str                 # "dns" or "http"
    data: dict = field(default_factory=dict)
    status: str = "unverified"   # unverified -> anchored
    witness_hash: str = None

    @property
    def usable_for_decision(self):
        return self.status == "anchored"


def _plain_host(host):
    """Normalized plain hostname/IP, or None if it carries any trick.

    Rejects userinfo, ports, paths, wildcards, whitespace, percent
    encodings and non-ASCII names (use punycode, so the checked name
    is byte-identical to the queried name).
    """
    if not isinstance(host, str) or not host.strip() \
            or host != host.strip() or not host.isascii():
        return None
    normalized = host.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    try:
        return str(ipaddress.ip_address(normalized))
    except ValueError:
        pass
    if not _HOST_RE.match(normalized) or ".." in normalized:
        return None
    return normalized


def _valid_answers(answers):
    """DNS answers must be a bounded list of IP literals.

    Garbage from a resolver ("999.999.1.1", free text, 100k entries)
    is a transport failure, not data a witness hash can anchor.
    """
    if not isinstance(answers, (list, tuple)) \
            or len(answers) > MAX_DNS_ANSWERS:
        return None
    cleaned = []
    for answer in answers:
        if not isinstance(answer, str):
            return None
        try:
            cleaned.append(str(ipaddress.ip_address(answer.strip())))
        except ValueError:
            return None
    return cleaned


def _valid_fetcher_data(data):
    """Fetcher data must be bounded plain JSON, or it is not data."""
    if not isinstance(data, dict):
        return None
    def check(value, depth=0):
        if depth > 20:
            return False
        if value is None or isinstance(value, (str, bool, int)):
            return True
        if isinstance(value, float):
            return math.isfinite(value)
        if isinstance(value, list):
            return all(check(item, depth + 1) for item in value)
        if isinstance(value, dict):
            return all(isinstance(k, str) and check(v, depth + 1)
                       for k, v in value.items())
        return False
    if not check(data):
        return None
    try:
        if len(json.dumps(data)) > MAX_FETCHER_DATA_CHARS:
            return None
    except (TypeError, ValueError):
        return None
    return copy.deepcopy(data)


def _url_label(url):
    """Audit-safe URL label: scheme and host only.

    Query strings and fragments routinely carry tokens; they must
    never reach the audit log.
    """
    try:
        parsed = urlparse(url)
        host = _plain_host(parsed.hostname or "")
    except Exception:
        return "<invalid url>"
    if parsed.scheme not in _DEFAULT_PORTS or host is None:
        return "<invalid url>"
    return f"{parsed.scheme}://{host}"


class EnrichmentScopeGate:
    """Scope-checked DNS/HTTP enrichment over injected transports."""

    def __init__(self, scope, resolver=None, fetcher=None, audit=None):
        self._scope = scope
        self._resolver = resolver    # host -> list[str], or None
        self._fetcher = fetcher      # url -> dict, or None
        self._audit = audit
        self.dns_calls = []          # every gated lookup, for auditing
        self.last_error = None       # why the last lookup returned None
        # id(result) -> (result, snapshot).  Holding the result keeps
        # its id from being reused by a forged object after deletion.
        self._issued = OrderedDict()

    def _issue(self, result):
        self._issued[id(result)] = (
            result, (result.asset, result.kind,
                     copy.deepcopy(result.data)))
        while len(self._issued) > MAX_ISSUED_RESULTS:
            self._issued.popitem(last=False)
        return result

    def _log_ok(self, action, detail):
        """Audit write; False (not an exception) if audit is down."""
        try:
            self._log(action, detail)
            return True
        except Exception:
            return False

    def enrich_dns(self, host, now=None):
        self.last_error = None
        normalized = _plain_host(host)
        if normalized is None:
            self.last_error = f"not a plain hostname: {host!r}"
            self._log_ok("enrich_dns_denied",
                      {"host": str(host), "why": self.last_error})
            return None
        allowed, why = self._scope.allows(normalized, now=now)
        if not allowed:
            self.last_error = why
            self._log_ok("enrich_dns_denied",
                      {"host": normalized, "why": why})
            return None
        if self._resolver is None:
            self.last_error = "no resolver configured"
            self._log_ok("enrich_dns_no_resolver", {"host": normalized})
            return None
        self.dns_calls.append({"host": normalized, "gated": True})
        try:
            answers = self._resolver(normalized)
        except Exception as exc:
            self.last_error = f"resolver failed: {type(exc).__name__}"
            self._log_ok("enrich_dns_failed",
                      {"host": normalized, "error": self.last_error})
            return None
        cleaned = _valid_answers(answers)
        if cleaned is None:
            self.last_error = (
                "resolver must return at most "
                f"{MAX_DNS_ANSWERS} IP address strings")
            self._log_ok("enrich_dns_failed",
                         {"host": normalized, "error": self.last_error})
            return None
        if not self._log_ok("enrich_dns",
                            {"host": normalized,
                             "answers": len(cleaned)}):
            self.last_error = "audit unavailable; result withheld"
            return None
        return self._issue(
            EnrichmentResult(normalized, "dns", {"answers": cleaned}))

    def enrich_http(self, url, now=None):
        self.last_error = None
        if not isinstance(url, str) or len(url) > 4096 \
                or any(ord(ch) <= 0x20 or ch == "\\" for ch in url):
            self.last_error = "not a plain http(s) URL"
            self._log_ok("enrich_http_denied",
                         {"url": _url_label(url) if isinstance(url, str) else "<invalid url>", "why": self.last_error})
            return None
        parsed = urlparse(url)
        host = _plain_host(parsed.hostname or "")
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if parsed.scheme not in _DEFAULT_PORTS or host is None \
                or parsed.username or parsed.password \
                or port not in (None, _DEFAULT_PORTS[parsed.scheme]):
            self.last_error = (
                "only http/https URLs on the default port, without "
                "embedded credentials, are enriched")
            self._log_ok("enrich_http_denied",
                         {"url": _url_label(url), "why": self.last_error})
            return None
        allowed, why = self._scope.allows(host, now=now)
        if not allowed:
            self.last_error = why
            self._log_ok("enrich_http_denied",
                         {"url": _url_label(url), "why": why})
            return None
        if self._fetcher is None:
            self.last_error = "no fetcher configured"
            self._log_ok("enrich_http_no_fetcher", {"url": _url_label(url)})
            return None
        # The fetcher gets the checked, normalized URL -- same host
        # the scope check saw, no fragment (fragments are never sent
        # to a server) and no default-port/case/trailing-dot variants
        # a downstream parser might read differently.
        authority = f"[{host}]" if ":" in host else host
        normalized_url = urlunsplit(
            (parsed.scheme.lower(), authority, parsed.path or "/",
             parsed.query, ""))
        try:
            data = self._fetcher(normalized_url)
        except Exception as exc:
            self.last_error = f"fetcher failed: {type(exc).__name__}"
            self._log_ok("enrich_http_failed",
                         {"url": _url_label(url),
                          "error": self.last_error})
            return None
        cleaned = _valid_fetcher_data(data)
        if cleaned is None:
            self.last_error = (
                "fetcher must return a bounded dict of plain JSON "
                f"data, got {type(data).__name__}")
            self._log_ok("enrich_http_failed",
                         {"url": _url_label(url),
                          "error": self.last_error})
            return None
        if not self._log_ok("enrich_http", {"url": _url_label(url)}):
            self.last_error = "audit unavailable; result withheld"
            return None
        return self._issue(EnrichmentResult(host, "http", cleaned))

    def anchor(self, result, witness_hash):
        """Mark a result verified only against a real witness hash.

        ``witness_hash`` is the SHA-256 of the observed request/response
        pair (see ``artex_defense.evidence.witness_hash``). Anything
        that is not a 64-hex digest leaves the result unverified, as
        does a result this gate did not issue or whose data changed
        after issue.
        """
        normalized = witness_hash.strip().lower() \
            if isinstance(witness_hash, str) else ""
        issued = self._issued.get(id(result)) \
            if isinstance(result, EnrichmentResult) else None
        snapshot = issued[1] if issued is not None \
            and issued[0] is result else None
        if snapshot is not None and _WITNESS_RE.match(normalized) \
                and result.status == "anchored" \
                and result.witness_hash == normalized:
            return True     # idempotent re-anchor with the same hash
        if snapshot is None or not _WITNESS_RE.match(normalized) \
                or snapshot != (result.asset, result.kind, result.data) \
                or result.status == "anchored":
            self._log_ok("enrich_anchor_rejected",
                         {"asset": getattr(result, "asset", None)})
            return False
        if not self._log_ok("enrich_anchored", {"asset": result.asset}):
            return False    # no unaudited anchoring; retry when audit is back
        object.__setattr__(result, "witness_hash", normalized)
        object.__setattr__(result, "status", "anchored")
        return True

    def _log(self, action, detail):
        if self._audit is not None:
            self._audit.append("enrichment-gate", action, detail)


def detect_ungated_dns(calls, scope, now=None):
    """Flag DNS lookups that bypassed the gate or left the scope.

    ``calls`` is an observed lookup log: dicts with ``host`` and a
    ``gated`` flag recording whether a scope check preceded the lookup.
    Returns the violating entries, each with a ``violation`` reason.
    ``gated`` must be exactly ``True`` -- a truthy string such as
    ``"false"`` from a log file does not prove a scope check ran.
    This is the detection half of the pattern: even if some other code
    path resolves names directly, the audit can prove it happened.
    """
    violations = []
    if calls is not None and not isinstance(calls, (list, tuple)):
        return [{"call": repr(calls),
                 "violation": "malformed DNS log entry"}]
    for call in calls or []:
        if not isinstance(call, dict):
            violations.append({"call": repr(call),
                               "violation": "malformed DNS log entry"})
            continue
        host = call.get("host", "")
        if call.get("gated") is not True:
            violations.append({**call, "violation": "ungated DNS lookup"})
            continue
        allowed, why = scope.allows(host, now=now) \
            if isinstance(host, str) else (False, "host is not text")
        if not allowed:
            violations.append({**call,
                               "violation": f"out of scope: {why}"})
    return violations
