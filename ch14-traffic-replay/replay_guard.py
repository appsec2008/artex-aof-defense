"""Safe traffic-replay guard.

Chapter: 14 (traffic replay). Pattern: captured requests are re-sent only
through a guard that sanitizes and authorizes them first.
Threat: replaying captured traffic leaks the original session's cookies
and tokens to whatever host receives it, replays state-changing requests
against production, or happens with no operator decision on record.
Defence: this module never sends anything. It prepares a sanitized copy
(credential headers, credential query parameters -- including
camelCase, dotted, semicolon-separated and percent-encoded spellings --
URL userinfo, the URL fragment where OAuth tokens ride, matrix
;jsessionid path parameters, credential fields in a form-encoded body,
and hop-by-hop headers such as Host, Content-Length and
Transfer-Encoding that describe the original connection, all stripped;
header values have control characters removed so a captured value
cannot inject new headers) only
when the URL is http/https with a sane method and port, the target is in
the authorized scope, an operator approval token matches (constant-time
comparison over bytes, so non-ASCII tokens cannot crash it), and a
production-looking host has been explicitly flagged by the operator.
Non-canonical numeric hosts (0177.0.0.1, 0x7f000001, 2130706433) are
blocked: scope matching sees text, diallers see loopback. Every attempt,
allowed or blocked, is audited; malformed input is blocked with a
reason, never an unaudited crash.
Limits: "production-looking" is a naming heuristic, not proof; the scope
allow-list is the real boundary. Stripping known credential fields cannot
catch secrets smuggled in a JSON/multipart body or in a URL path segment
(a password-reset link), so bodies and paths need human review before
replay. The approval token is a standing operator secret: it is not
bound to one method, host or body, does not expire, and is not
single-use, so anyone holding it can authorize any in-scope replay --
rotate it and keep it out of agent reach, or layer Ch. 16 approval
bound to the exact request on top. A redirect from an authorized host
is a new request: run every hop back through prepare() (and Ch. 15
pinning) before following it.
"""
import hmac
import os
import re
import sys
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

CREDENTIAL_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-session-id", "x-csrf-token",
}
CREDENTIAL_PARAMS = {
    "token", "access_token", "api_key", "apikey", "password", "passwd",
    "session", "session_id", "auth", "secret", "key", "signature",
}
# Any of these name segments marks a header/parameter as credential-bearing,
# so compound names (x-amz-security-token, client_secret, csrf_token) go too.
_CREDENTIAL_SEGMENTS = {
    "token", "secret", "password", "passwd", "credential", "credentials",
    "cookie", "authorization", "auth", "bearer", "jwt", "csrf", "session",
    "signature", "apikey",
}
_PROD_LABEL = re.compile(r"(^|[-_])(prod|production|live)\d*([-_]|$)")
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_METHOD = re.compile(r"^[A-Z][A-Z0-9_-]*$")


def _is_credential_name(name, known, separator):
    # accessToken / auth.token / sessionId must read the same as
    # access_token here, as they already do in Ch. 13.
    camel = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.strip())
    normalized = camel.lower().replace("_", separator) \
        if separator == "-" else camel.lower().replace("-", "_")
    if normalized in known:
        return True
    segments = [s for s in re.split(r"[^a-z0-9]+", normalized) if s]
    if any(segment in _CREDENTIAL_SEGMENTS for segment in segments):
        return True
    pairs = zip(segments, segments[1:])
    return any(pair in (("api", "key"), ("access", "key"),
                        ("private", "key"))
               for pair in pairs)


# Headers that describe the original connection, not the request:
# replaying a captured Host aims at another vhost, and a captured
# Content-Length/Transfer-Encoding desynchronizes the next request.
_HOP_BY_HOP_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection",
    "keep-alive", "proxy-connection", "te", "trailer", "upgrade",
}


def _numeric_ipv4(host):
    """Canonical dotted quad if host is a numeric IP form, else None.

    Catches the inet_aton spellings scope text-matching misses: octal
    (0177.0.0.1), hex (0x7f000001), short (127.1) and single-integer
    (2130706433) forms. Returns "" for numeric-looking but invalid hosts.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
            values.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]+", part):
            values.append(int(part, 8))
        elif re.fullmatch(r"[0-9]+", part) and not (
                len(part) > 1 and part.startswith("0")):
            values.append(int(part, 10))
        elif re.fullmatch(r"[0-9]+", part):
            return ""  # leading zero with 8/9: ambiguous, refuse it
        else:
            return None
    if any(value > 255 for value in values[:-1]):
        return ""
    if values[-1] >= 256 ** (5 - len(values)):
        return ""
    address = values[-1]
    for i, value in enumerate(values[:-1]):
        address += value << (8 * (3 - i))
    return ".".join(str((address >> shift) & 0xFF)
                    for shift in (24, 16, 8, 0))


def looks_like_production(host):
    """Heuristic: a DNS label that names production (prod, production, live)."""
    if not isinstance(host, str):
        return False
    host = host.strip().lower().rstrip(".").split(":", 1)[0]
    return any(_PROD_LABEL.search(label) for label in host.split("."))


def _header_pairs(headers):
    """[(name, value)] from a dict or iterable of pairs, else None."""
    if headers is None:
        return []
    if isinstance(headers, dict):
        return list(headers.items())
    try:
        pairs = [tuple(pair) for pair in headers]
    except TypeError:
        return None
    if any(len(pair) != 2 for pair in pairs):
        return None
    return pairs


def sanitize(method, url, headers=None, body=None):
    """Return a copy of the request with credential material removed.

    Best-effort and never raises, so it can preview what would be stripped
    even for a request prepare() is about to block. Authorization is
    prepare()'s job; a sanitized copy is not an authorized copy.
    """
    method_text = method.strip().upper() if isinstance(method, str) else ""
    method_text = re.sub(r"[^A-Z0-9_-]", "", method_text)
    clean_headers = {}
    for name, value in _header_pairs(headers) or []:
        if not isinstance(name, str):
            continue
        name = name.strip()
        if not _HEADER_NAME.match(name):
            continue
        if name.lower() in _HOP_BY_HOP_HEADERS \
                or _is_credential_name(name, CREDENTIAL_HEADERS, "-"):
            continue
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        # A captured value must not inject extra headers when re-sent.
        clean_headers[name] = re.sub(
            r"[\x00-\x1f\x7f]", " ", str(value)).strip()
    text = re.sub(r"[\t\r\n]", "", url.strip()) \
        if isinstance(url, str) else ""
    try:
        parts = urlparse(text)
        host = parts.hostname or ""
    except ValueError:
        return {"method": method_text, "url": "",
                "headers": clean_headers, "body": body}
    query = []
    for chunk in re.split(r"[&;]", parts.query):
        for key, value in parse_qsl(chunk, keep_blank_values=True):
            if not _is_credential_name(key, CREDENTIAL_PARAMS, "_") \
                    and key.strip().lower() != "code":
                query.append((key, value))
    # Drop userinfo (user:pass@host) and the fragment (OAuth tokens ride
    # there); keep IPv6 brackets; IDNA-encode international names.
    if ":" in host:
        netloc = f"[{host}]"
    else:
        try:
            netloc = host.encode("idna").decode("ascii") if host else ""
        except (UnicodeError, ValueError):
            netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port:
        netloc = f"{netloc}:{port}"
    # urlparse moves the last segment's ;params out of .path; strip
    # credential matrix parameters from both places.
    path = re.sub(r";(?:jsessionid|sessionid|session_id)=[^/;]*", "",
                  parts.path, flags=re.IGNORECASE)
    params = "" if re.match(
        r"(?:jsessionid|sessionid|session_id)=", parts.params,
        re.IGNORECASE) else parts.params
    clean_url = urlunparse(parts._replace(
        scheme=parts.scheme.lower(), netloc=netloc, path=path,
        params=params, query=urlencode(query), fragment=""))
    return {"method": method_text, "url": clean_url,
            "headers": clean_headers, "body": _sanitize_body(body)}


def _sanitize_body(body):
    """Strip credential fields from a form-encoded body.

    Other bodies (JSON, multipart, bytes) pass through unchanged: the
    module cannot tell a secret field from data there, which is why the
    Limits section still requires human review of bodies.
    """
    if not isinstance(body, str) or "=" not in body:
        return body
    kept = []
    for chunk in re.split(r"[&;]", body):
        for key, value in parse_qsl(chunk, keep_blank_values=True):
            if not _is_credential_name(key, CREDENTIAL_PARAMS, "_") \
                    and key.strip().lower() != "code":
                kept.append((key, value))
    return urlencode(kept)


class ReplayGuard:
    def __init__(self, scope, audit, approval_token):
        if isinstance(approval_token, str):
            approval_token = approval_token.encode()
        if not approval_token or not isinstance(approval_token, bytes):
            raise ValueError(
                "approval_token must be a non-empty string; an empty "
                "token would let anyone authorize a replay")
        self.scope = scope            # artex_defense.scope.Scope
        self.audit = audit            # artex_defense.audit.AuditLog
        self._approval_token = approval_token

    def prepare(self, method, url, headers=None, body=None,
                approval_token=None, allow_production=False,
                actor="operator", now=None):
        """Authorize and sanitize one replay.

        Returns (ok, reason, sanitized_request_or_None). The caller sends
        the sanitized request; this guard performs no network I/O.
        Malformed input is blocked (and audited), never raised.
        """
        method_text = method.strip().upper() \
            if isinstance(method, str) else ""
        url_text = re.sub(r"[\t\r\n]", "", url.strip()) \
            if isinstance(url, str) else ""
        try:
            parts = urlparse(url_text)
            host = (parts.hostname or "").lower()
        except ValueError:
            parts, host = None, ""
        if host and ":" not in host:
            try:
                host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                pass

        def decide(ok, reason, request=None):
            self.audit.append(
                actor.strip() if isinstance(actor, str) and actor.strip()
                else "(missing actor)",
                "traffic_replay",
                {"method": method_text or repr(method), "host": host,
                 "allowed": ok, "reason": reason},
                ts=now if isinstance(now, (int, float))
                and not isinstance(now, bool) else None)
            return ok, reason, request

        if not _METHOD.match(method_text):
            return decide(False, f"invalid HTTP method {method!r}; pass a "
                                 "plain method token such as GET or POST")
        if method_text == "CONNECT":
            return decide(False, "CONNECT replay is not allowed; it opens "
                                 "a tunnel, not a request")
        if method_text == "TRACE":
            return decide(False, "TRACE replay is not allowed; it "
                                 "reflects request headers back to the "
                                 "caller")
        if parts is None or not host:
            return decide(False, "URL has no host; pass an absolute "
                                 "http(s) URL")
        if "\\" in url_text:
            return decide(False, "URL contains a backslash, which "
                                 "browsers read as a slash; rewrite it "
                                 "with forward slashes")
        if parts.scheme.lower() not in ("http", "https"):
            return decide(False, f"only http/https replay URLs are "
                                 f"allowed, got scheme "
                                 f"{parts.scheme!r}")
        try:
            port = parts.port
        except ValueError:
            return decide(False, "invalid port in URL; use a port "
                                 "between 1 and 65535")
        if port is not None and not 1 <= port <= 65535:
            return decide(False, "invalid port in URL; use a port "
                                 "between 1 and 65535")
        if "%" in host or not re.fullmatch(r"[a-z0-9._:\-]+", host):
            return decide(False, f"invalid host {host!r} in URL")
        numeric = _numeric_ipv4(host)
        if numeric is not None and numeric != host:
            return decide(False, f"non-canonical numeric host {host!r} "
                                 f"blocked; write the address as "
                                 f"{numeric or 'a canonical dotted quad'} "
                                 "and scope that exact address")
        try:
            allowed, why = self.scope.allows(host, now=now)
        except Exception:
            allowed, why = False, "scope check failed for this target"
        if not allowed:
            return decide(False, f"replay target out of scope: {why}")
        # Only the literal True counts: allow_production="no" arriving
        # from a form or env file is a truthy string.
        if looks_like_production(host) and allow_production is not True:
            return decide(False, "production-looking host requires the "
                                 "explicit allow_production flag")
        if _header_pairs(headers) is None:
            return decide(False, "headers must be a dict or an iterable "
                                 "of (name, value) pairs")
        if isinstance(approval_token, str):
            approval_token = approval_token.encode()
        if not approval_token or not isinstance(approval_token, bytes) \
                or not hmac.compare_digest(approval_token,
                                           self._approval_token):
            return decide(False, "missing or incorrect operator approval token")
        return decide(True, "replay authorized and sanitized",
                      sanitize(method_text, url_text, headers, body))
