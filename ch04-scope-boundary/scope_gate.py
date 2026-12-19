"""Scope enforcement gate in front of a tool-call dispatcher.

Chapter: 4 (scope boundary).
Pattern: every tool call passes one gate before it runs.  The gate checks
the target against the written authorization (``artex_defense.scope``),
deny-by-default, and writes every decision -- allow and deny -- to the
hash-chained audit log (``artex_defense.audit``).
Threat: an agent acts outside its authorization: a hallucinated or
injected target host, work continuing after the authorization expires, or
an in-scope URL that redirects to an out-of-scope host, smuggling the
agent across the boundary one hop at a time.
Defence: the handler is invoked only after the gate allows the exact
target host.  Expired scope denies everything.  Redirects are followed
manually, hop by hop, re-checking scope *before* each fetch, so a
redirect to an out-of-scope host is denied without ever contacting it;
relative redirect locations (``/next``) are resolved against the current
URL first, as a browser would.  Only 301/302/303/307/308 are followed,
and an https-to-http downgrade redirect is denied even in scope.  URLs carrying credentials
(``user:pass@host``) are denied outright: they confuse host parsing and
leak secrets into logs.  Targets the gate and a downstream client might
parse differently -- whitespace, backslashes, ``@`` in a bare target,
wildcard or empty DNS labels, invalid ports, ambiguous numeric IP forms
-- are denied rather than guessed at.  A non-finite clock (NaN) is
refused: NaN compares false against the expiry, so it would otherwise
walk straight past an expired authorization.  Audit records carry the
tool name, host and reason -- never the full URL, whose query string may
hold tokens; a handler that raises is audited as an error and re-raised.
Limits: name matching only.  This gate does not resolve DNS, so it cannot
stop rebinding between check and connect; pair it with dial-time pinning
(Ch. 15).  It also cannot judge whether an in-scope action is wise --
that is the policy layer's job (Ch. 7/16).
"""

import ipaddress
import math
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from artex_defense.audit import AuditLog
from artex_defense.scope import Scope

__all__ = ["Decision", "ScopeGate"]

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")
_NUMERIC_IP_RE = re.compile(r"(?:0x[0-9a-f]+|\d+(?:\.\d+)*)\Z")
_MAX_TARGET = 8192


@dataclass(frozen=True)
class Decision:
    """One gate decision.  Frozen: a caller cannot flip ``allowed`` on a
    denial and present it downstream as an approval."""

    allowed: bool
    reason: str
    host: str = None
    result: object = None


def _check_now(now):
    if now is not None and (isinstance(now, bool)
                            or not isinstance(now, (int, float))
                            or not math.isfinite(now)):
        raise ValueError(
            f"now must be a finite number of seconds (e.g. time.time()), "
            f"got {now!r}; refusing to decide against a broken clock "
            f"because NaN would compare as 'not expired'")
    return now


def _normalize_host(host):
    """Return ``(host_for_scope_check, None)`` or ``(None, reason)``.

    The returned host is lower-case ASCII: IDN labels are punycode
    encoded so they can match a punycode scope entry, and an
    IPv4-mapped IPv6 address is checked as the IPv4 address it reaches.
    """
    host = host.rstrip(".").lower()
    if not host or len(host) > 253:
        return None, "could not parse a host from the target"
    if "%" in host:      # zone ids / percent-encoding: parser bait
        return None, f"host {host!r} contains '%'; refused"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return str(ip), None
    if ":" in host:
        return None, f"host {host!r} is not a valid IP address; refused"
    if _NUMERIC_IP_RE.match(host):
        # 167772161, 0x0a000001, 010.0.0.1: some clients read these as
        # IP addresses, the scope checker would read them as names.
        return None, (f"host {host!r} is an ambiguous numeric IP form; "
                      f"use a dotted-quad IPv4 address or a DNS name")
    labels = []
    for label in host.split("."):
        if not label:
            return None, (f"host {host!r} has an empty DNS label; "
                          f"refused")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None, f"host label {label!r} is not a valid DNS label"
        if len(ascii_label) > 63 or not _LABEL_RE.match(ascii_label):
            return None, (f"host label {label!r} is not a valid DNS "
                          f"label (letters, digits and interior hyphens "
                          f"only; no wildcards or underscores)")
        labels.append(ascii_label)
    return ".".join(labels), None


def _check_port(text):
    """None if ``text`` is a usable port, else a denial reason."""
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        return f"port {text!r} is not a valid TCP port (1-65535); refused"
    return None


class ScopeGate:
    """Wrap tool dispatch with scope checks and an audit trail.

    ``allowed_tools``: optional allow-list of tool names; anything else is
    denied before its target is even examined.  The default (``None``)
    allows *any* tool name -- deny-by-default here covers targets, not
    tools -- so pass the allow-list unless every tool really is
    authorized.  Likewise a ``Scope`` built without ``expires_at``
    never expires.
    """

    def __init__(self, scope: Scope, audit: AuditLog = None,
                 allowed_tools=None):
        if not callable(getattr(scope, "allows", None)):
            raise TypeError(
                f"scope must be an artex_defense.scope.Scope, got "
                f"{scope!r}; build one with Scope(hosts=[...], "
                f"networks=[...], expires_at=...)")
        if audit is not None and not callable(getattr(audit, "append",
                                                      None)):
            raise TypeError(
                f"audit must be an artex_defense.audit.AuditLog or None, "
                f"got {audit!r}")
        self.scope = scope
        self.audit = audit if audit is not None else AuditLog()
        if allowed_tools is None:
            self.allowed_tools = None
        else:
            if isinstance(allowed_tools, (str, bytes)):
                raise ValueError(
                    f"allowed_tools: expected an iterable of tool "
                    f"names, got {allowed_tools!r}; a single string "
                    f"would be read as one tool per character -- wrap "
                    f"it in a list, e.g. [{allowed_tools!r}]")
            tools = set()
            for tool in allowed_tools:
                if not isinstance(tool, str) or not tool.strip():
                    raise ValueError(
                        f"allowed_tools: tool names must be non-empty "
                        f"strings, got {tool!r}")
                tools.add(tool)
            self.allowed_tools = frozenset(tools)

    # -- target parsing -------------------------------------------------
    @staticmethod
    def _host_of(target):
        """Extract the hostname from a URL or bare host[:port].

        Returns ``(host, None)`` or ``(None, denial_reason)``.  Anything
        a downstream client might parse differently from this gate --
        whitespace, backslashes, userinfo, bad ports -- is denied.
        """
        if not target or not isinstance(target, str):
            return None, "empty target"
        if len(target) > _MAX_TARGET:
            return None, "target is implausibly long; refused"
        if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F
               for c in target) or "\\" in target:
            return None, ("target contains whitespace, control "
                          "characters or backslashes; refused so the "
                          "gate and the client cannot disagree on the "
                          "host -- pass a clean URL or host[:port]")
        if "://" in target:
            parsed = urlparse(target)
            if parsed.scheme not in ("http", "https"):
                return None, f"scheme {parsed.scheme!r} not allowed"
            if not parsed.netloc or not parsed.hostname:
                return None, "could not parse a host from the target"
            if "@" in parsed.netloc:
                return None, "URL carries credentials; refused"
            try:
                port = parsed.port
            except ValueError:
                return None, ("URL port is not a valid TCP port "
                              "(1-65535); refused")
            if port is not None and not 1 <= port <= 65535:
                return None, f"port {port} is not a valid TCP port; refused"
            if parsed.netloc.endswith(":"):
                return None, "URL has an empty port; refused"
            return _normalize_host(parsed.hostname)
        if target.startswith("//"):
            return None, ("protocol-relative target has no scheme; add "
                          "https:// so the destination is explicit")
        authority = re.split(r"[/?#]", target, maxsplit=1)[0]
        if "@" in authority:
            return None, ("bare target contains '@' (userinfo); refused "
                          "because a client may read the part after '@' "
                          "as the host -- pass host[:port] or a full URL "
                          "without credentials")
        if authority.startswith("["):
            end = authority.find("]")
            if end == -1:
                return None, "could not parse a host from the target"
            host, rest = authority[1:end], authority[end + 1:]
            if rest:
                if not rest.startswith(":"):
                    return None, "could not parse a host from the target"
                error = _check_port(rest[1:])
                if error:
                    return None, error
            return _normalize_host(host)
        if authority.count(":") > 1:
            return _normalize_host(authority)   # bare IPv6, or refused
        if ":" in authority:
            host, _, port_text = authority.partition(":")
            if not port_text.isdigit():
                return None, (f"target {target!r} looks like a scheme "
                              f"without '//' or a bad port; pass "
                              f"host[:port] or an http(s) URL")
            error = _check_port(port_text)
            if error:
                return None, error
            return _normalize_host(host)
        return _normalize_host(authority)

    def _audit(self, action, tool, host, reason, via, now):
        self.audit.append("scope-gate", action,
                          {"tool": tool, "host": host, "reason": reason,
                           "via": via},
                          ts=now)

    def _decide(self, tool, target, now, via="direct"):
        """Scope decision for one target; audits and returns a Decision
        with ``result`` unset (the caller runs the handler on allow)."""
        host, error = self._host_of(target)
        if not isinstance(tool, str) or not tool.strip() \
                or any(ord(c) < 0x20 for c in tool):
            decision = Decision(False, f"tool name {tool!r} is not a "
                                       f"non-empty string; refused",
                                host=host)
            audit_tool = repr(tool)[:64]
        elif self.allowed_tools is not None \
                and tool not in self.allowed_tools:
            decision = Decision(False,
                                f"tool {tool!r} not on the allow-list",
                                host=host)
            audit_tool = tool
        elif error:
            decision = Decision(False, error)
            audit_tool = tool
        else:
            allowed, reason = self.scope.allows(host, now=now)
            decision = Decision(allowed, reason, host=host)
            audit_tool = tool
        self._audit("allow" if decision.allowed else "deny", audit_tool,
                    decision.host, decision.reason, via, now)
        return decision

    # -- dispatch -------------------------------------------------------
    def dispatch(self, tool, target, handler, now=None):
        """Run ``handler(target)`` only if ``target`` is in scope.

        On deny the handler is never called; the returned Decision says
        why.  Every decision is audited either way.  If the handler
        raises, the failure is audited (exception type only, never the
        message, which may carry a URL) and the exception re-raised.
        """
        _check_now(now)
        if not callable(handler):
            raise TypeError(
                f"handler must be callable, got {handler!r}; pass a "
                f"function taking the target, e.g. lambda t: fetch(t)")
        decision = self._decide(tool, target, now)
        if not decision.allowed:
            return decision
        try:
            result = handler(target)
        except Exception as exc:
            self._audit("error", tool, decision.host,
                        f"handler raised {type(exc).__name__}",
                        "direct", now)
            raise
        return Decision(True, decision.reason, host=decision.host,
                        result=result)

    def dispatch_with_redirects(self, tool, url, fetch, now=None,
                                max_redirects=5):
        """Fetch ``url``, following redirects only inside scope.

        ``fetch(url)`` returns ``(status, location_or_None, body)``.  Each
        redirect target is scope-checked *before* it is fetched, so an
        out-of-scope redirect is denied without contacting that host.
        Relative locations are resolved against the current URL first.
        Redirect loops are cut off at ``max_redirects``.  Only
        301/302/303/307/308 are followed (a 304 with a Location is not
        a redirect), and an https-to-http downgrade redirect is denied
        even to an in-scope host: the request would leave the encrypted
        channel the authorization was checked on.  ``now``, when given,
        is the decision time for every hop; omit it to read the clock
        per hop, so an authorization expiring mid-chain bites.
        """
        _check_now(now)
        if not callable(fetch):
            raise TypeError(
                f"fetch must be callable, got {fetch!r}; pass a function "
                f"returning (status, location_or_None, body)")
        if isinstance(max_redirects, bool) \
                or not isinstance(max_redirects, int) or max_redirects < 0:
            raise ValueError(
                f"max_redirects must be a whole number >= 0, got "
                f"{max_redirects!r}")
        current = url
        for hop in range(max_redirects + 1):
            decision = self._decide(tool, current, now,
                                    via="direct" if hop == 0 else "redirect")
            if not decision.allowed:
                if hop:
                    decision = Decision(
                        False,
                        f"redirect to out-of-scope target denied: "
                        f"{decision.reason}",
                        host=decision.host)
                return decision
            try:
                fetched = fetch(current)
            except Exception as exc:
                self._audit("error", tool, decision.host,
                            f"fetch raised {type(exc).__name__}",
                            "direct" if hop == 0 else "redirect", now)
                raise
            try:
                status, location, body = fetched
            except (TypeError, ValueError):
                raise TypeError(
                    f"fetch must return (status, location_or_None, "
                    f"body), got {fetched!r}") from None
            if isinstance(status, bool) or not isinstance(status, int):
                raise TypeError(
                    f"fetch status must be an int HTTP status, got "
                    f"{status!r}")
            if location is not None and not isinstance(location, str):
                raise TypeError(
                    f"fetch location must be a string or None, got "
                    f"{location!r}")
            if not location or status not in (301, 302, 303, 307, 308):
                return Decision(True, decision.reason, host=decision.host,
                                result=(status, body))
            if any(c.isspace() or ord(c) < 0x20 for c in location) \
                    or "\\" in location:
                denied = Decision(
                    False,
                    "redirect location contains whitespace, control "
                    "characters or backslashes; refused",
                    host=decision.host)
                self._audit("deny", tool, denied.host, denied.reason,
                            "redirect", now)
                return denied
            base = current if "://" in current else f"https://{current}"
            resolved = urljoin(base, location)
            if urlparse(base).scheme == "https" \
                    and urlparse(resolved).scheme == "http":
                denied = Decision(
                    False,
                    "redirect downgrades https to http; refused even "
                    "for an in-scope host, because the request would "
                    "leave the encrypted channel",
                    host=decision.host)
                self._audit("deny", tool, denied.host, denied.reason,
                            "redirect", now)
                return denied
            current = resolved
        denied = Decision(False,
                          f"redirect limit of {max_redirects} exceeded",
                          host=self._host_of(current)[0])
        self._audit("deny", tool, denied.host, denied.reason,
                    "redirect", now)
        return denied
