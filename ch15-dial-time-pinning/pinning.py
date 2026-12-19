"""Dial-time DNS pinning checker.

Chapter: 15 (dial-time pinning). Pattern: resolve a hostname once, pin
the answer, and dial the pinned address while keeping the hostname for
TLS SNI and the Host header.
Threat: DNS rebinding -- a name resolves to an in-scope public address
when checked and to a private/internal address when dialled -- plus
redirects from a public name to private addresses (SSRF into metadata
endpoints and internal services).
Defence: the first resolution is pinned; a second resolution that differs
is treated as rebinding and blocked, and re-pinning a different answer is
refused unless the caller passes allow_repin=True deliberately (TTL
expiry is a decision, not an accident). A public name resolving to a
non-public address -- private, loopback, link-local, CGNAT shared space,
documentation, multicast, reserved, or an IPv6 form embedding a private
IPv4 (mapped, 6to4, Teredo, NAT64) -- is blocked unless the operator
explicitly allows private targets. Non-canonical numeric hosts
(0177.0.0.1, 0x7f000001, 2130706433, 127.1) are blocked outright: text
scope checks and inet_aton diallers disagree about what they mean. SNI
and Host must match the pinned hostname, with a valid port. Redirects
must be http/https (or relative, staying on the current host), carry no
userinfo, and their target is pinned on success so the dial cannot race
a second, different resolution. The resolver is injected, so tests need
no network; resolver failures block with a reason instead of raising.
Limits: pinning one name does not stop a server redirecting to a
different in-scope name; check every redirect hop with check_redirect
and dial pinned_ips() for the target it approved. Scope and SNI/Host
checks happen only when the caller supplies them (scope=..., sni=...,
host_header=...): a checker built without a scope pins any public
name, and verify() without sni/host_header cannot notice a mismatch.
Redirect scheme downgrade (https to http) and non-standard ports are
not checked -- the origin scheme is not an input -- so enforce those
in the fetcher. TTL expiry is the caller's concern: re-pin
deliberately with allow_repin=True, never silently, and re-check scope
before dialling a pin stored earlier; pinned_ips() itself does not
re-validate scope or freshness.
"""
import ipaddress
import os
import re
import sys
import threading
from itertools import islice
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

_MAX_ADDRESSES = 64
_HOST_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$")


def _embedded_ipv4(ip):
    """IPv4 embedded in a mapped/6to4/Teredo/NAT64 IPv6 address, or None."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _is_non_public(ip):
    embedded = _embedded_ipv4(ip)
    if embedded is not None and _is_non_public(embedded):
        return True
    # is_global is the IANA special-registry test: it covers private,
    # loopback, link-local, CGNAT (100.64/10), documentation and
    # benchmarking ranges that is_private alone misses.
    return (not ip.is_global or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified)


def _numeric_ipv4(host):
    """Canonical dotted quad if host is a numeric IP form, else None.

    Returns "" for numeric-looking but invalid hosts (see Ch. 14).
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
            return ""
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


def _norm(host):
    """Canonical hostname, or None if host is not a usable hostname/IP.

    Lowercases, strips one trailing dot, IDNA-encodes international
    names (so a homoglyph name cannot impersonate an ASCII scope entry),
    and rejects URLs, ports, userinfo, empty labels and non-canonical
    numeric IP spellings.
    """
    if not isinstance(host, str):
        return None
    text = host.strip().lower().rstrip(".")
    if not text or len(text) > 253 or any(
            char in text for char in "/@\\% \t\r\n"):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if ":" in text:
        return None  # not a valid IP literal, and names have no colon
    numeric = _numeric_ipv4(text)
    if numeric is not None:
        return None  # non-canonical numeric form; caller explains
    try:
        text = text.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    labels = text.split(".")
    if any(not label or len(label) > 63
           or not _HOST_LABEL.match(label) for label in labels):
        return None
    return text


def _invalid_host_reason(host):
    if isinstance(host, str):
        numeric = _numeric_ipv4(host.strip().lower().rstrip("."))
        if numeric is not None:
            return (f"non-canonical numeric host {host!r} blocked; write "
                    f"the address as {numeric or 'a canonical dotted quad'}")
    return (f"invalid hostname {host!r}; pass a bare hostname or IP "
            "literal, without scheme, port or userinfo")


class PinningChecker:
    def __init__(self, resolver, scope=None, allow_private=False, audit=None):
        """resolver: callable(hostname) -> iterable of IP strings."""
        self.resolver = resolver
        self.scope = scope
        # Only the literal True counts: allow_private="false" arriving
        # from a form or env file is a truthy string.
        self.allow_private = allow_private is True
        self.audit = audit
        self._pins = {}   # host -> frozenset of pinned IP strings
        self._lock = threading.RLock()

    def _log(self, host, ok, reason):
        if self.audit is not None:
            self.audit.append("pinning-checker", "dns_pin_check",
                              {"host": host, "allowed": ok, "reason": reason})
        return ok, reason

    def _scope_ok(self, host, now):
        if self.scope is None:
            return True, ""
        try:
            return self.scope.allows(host, now=now)
        except Exception:
            return False, "scope check failed for this host"

    def _resolve_checked(self, host):
        """Resolve and validate. Returns (ips, error_reason_or_None)."""
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            answers = [literal]
        else:
            try:
                raw = self.resolver(host)
            except Exception as exc:
                return None, (f"resolver failed for {host} "
                              f"({type(exc).__name__}); blocked")
            if isinstance(raw, (str, bytes)):
                raw = [raw]
            if raw is None:
                return None, "name did not resolve"
            try:
                answers = list(islice(iter(raw), _MAX_ADDRESSES + 1))
            except TypeError:
                return None, "resolver returned an invalid address"
            if len(answers) > _MAX_ADDRESSES:
                return None, (f"resolver returned more than "
                              f"{_MAX_ADDRESSES} addresses; blocked")
            try:
                answers = [ipaddress.ip_address(
                    a.decode() if isinstance(a, bytes) else a)
                    for a in answers]
            except (ValueError, TypeError):
                return None, "resolver returned an invalid address"
        if not answers:
            return None, "name did not resolve"
        # Dial the plain IPv4 form of a mapped answer, not ::ffff:a.b.c.d,
        # which some diallers treat as a different destination class.
        answers = [ip.ipv4_mapped if isinstance(
            ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
            else ip for ip in answers]
        if not self.allow_private:
            for ip in answers:
                if _is_non_public(ip):
                    return None, (f"public name resolves to non-public "
                                  f"address {ip}; blocked")
        return frozenset(str(ip) for ip in answers), None

    def pin(self, host, now=None, allow_repin=False):
        """Resolve once and pin. Returns (ok, reason); see pinned_ips().

        Re-pinning a *different* answer is refused unless allow_repin=True:
        silently replacing the pin is exactly what rebinding needs.
        """
        with self._lock:
            normalized = _norm(host)
            if normalized is None:
                return self._log(repr(host), False,
                                 _invalid_host_reason(host))
            host = normalized
            allowed, why = self._scope_ok(host, now)
            if not allowed:
                return self._log(host, False, f"out of scope: {why}")
            ips, error = self._resolve_checked(host)
            if error:
                return self._log(host, False, error)
            existing = self._pins.get(host)
            if existing is not None and existing != ips \
                    and allow_repin is not True:
                return self._log(
                    host, False,
                    f"already pinned to {sorted(existing)}; refusing to "
                    "silently re-pin a different answer (possible DNS "
                    "rebinding) -- pass allow_repin=True only after a "
                    "deliberate TTL decision")
            self._pins[host] = ips
            return self._log(host, True, f"pinned {sorted(ips)}")

    def pinned_ips(self, host):
        """The addresses the caller may dial for this host (sorted tuple)."""
        normalized = _norm(host)
        if normalized is None:
            return ()
        with self._lock:
            return tuple(sorted(self._pins.get(normalized, ())))

    def verify(self, host, sni=None, host_header=None, now=None):
        """Re-resolve and compare with the pin; check SNI/Host agreement."""
        with self._lock:
            normalized = _norm(host)
            if normalized is None:
                return self._log(repr(host), False,
                                 _invalid_host_reason(host))
            host = normalized
            if host not in self._pins:
                return self._log(host, False, "host was never pinned")
            allowed, why = self._scope_ok(host, now)
            if not allowed:
                return self._log(host, False, f"out of scope: {why}")
            if sni is not None and _norm(sni) != host:
                return self._log(host, False,
                                 f"SNI {sni!r} does not match pinned host")
            if host_header is not None:
                header_host = self._parse_host_header(host_header)
                if header_host != host:
                    return self._log(host, False,
                                     f"Host header {host_header!r} does "
                                     f"not match pinned host")
            ips, error = self._resolve_checked(host)
            if error:
                return self._log(host, False, error)
            if ips != self._pins[host]:
                return self._log(host, False,
                                 "second resolution differs from pin; "
                                 "possible DNS rebinding, blocked")
            return self._log(host, True, "resolution matches pin")

    @staticmethod
    def _parse_host_header(value):
        """Canonical host from a Host header value, or None if malformed."""
        if not isinstance(value, str):
            return None
        text = value.strip()
        if not text or any(char in text for char in "/@\\ \t\r\n"):
            return None
        if text.startswith("["):
            closing = text.find("]")
            if closing < 0:
                return None
            host, rest = text[1:closing], text[closing + 1:]
            if rest and not (rest.startswith(":")
                             and rest[1:].isdigit()
                             and 1 <= int(rest[1:]) <= 65535):
                return None
            return _norm(host)
        if text.count(":") == 1:
            host, _, port = text.partition(":")
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                return None
            text = host
        elif ":" in text:
            return None
        return _norm(text)

    def check_redirect(self, from_host, location, now=None):
        """Validate one redirect hop before following it.

        On success for an absolute redirect the target is pinned, so the
        caller dials pinned_ips(target) instead of resolving again.
        """
        with self._lock:
            if not isinstance(location, str) or not location.strip():
                return self._log(repr(from_host), False,
                                 "redirect location is required")
            text = re.sub(r"[\t\r\n]", "", location.strip())
            if "\\" in text:
                return self._log(repr(from_host), False,
                                 "redirect contains a backslash, which "
                                 "browsers read as a slash; blocked")
            try:
                target = urlparse(text)
            except ValueError:
                return self._log(repr(from_host), False,
                                 "redirect location is not a valid URL")
            if not target.scheme and not target.netloc:
                # Relative redirect: stays on the current host. Safe only
                # if that host is in scope *and* itself resolves
                # publicly; "stays put" on a metadata address is the
                # attack, not the defence. Pin the origin like any
                # other approved target.
                origin = _norm(from_host)
                if origin is None:
                    return self._log(repr(from_host), False,
                                     _invalid_host_reason(from_host))
                allowed, why = self._scope_ok(origin, now)
                if not allowed:
                    return self._log(origin, False,
                                     f"redirect origin out of scope: {why}")
                ips, error = self._resolve_checked(origin)
                if error:
                    return self._log(origin, False,
                                     f"redirect blocked: origin {error}")
                existing = self._pins.get(origin)
                if existing is not None and existing != ips:
                    return self._log(
                        origin, False,
                        "redirect origin resolution differs from its "
                        "pin; possible DNS rebinding, blocked")
                self._pins[origin] = ips
                return self._log(origin, True,
                                 "relative redirect stays on the "
                                 "current host, which resolves "
                                 "publicly and is pinned")
            if target.scheme.lower() not in ("http", "https"):
                return self._log(repr(from_host), False,
                                 f"only http/https redirects are allowed, "
                                 f"got scheme {target.scheme!r}")
            if target.username or target.password:
                return self._log(repr(from_host), False,
                                 "redirect URL contains userinfo/"
                                 "credentials; blocked")
            host = _norm(target.hostname)
            if host is None:
                return self._log(repr(from_host), False,
                                 _invalid_host_reason(target.hostname))
            try:
                target.port
            except ValueError:
                return self._log(host, False,
                                 "invalid port in redirect URL")
            allowed, why = self._scope_ok(host, now)
            if not allowed:
                return self._log(host, False,
                                 f"redirect target out of scope: {why}")
            ips, error = self._resolve_checked(host)
            if error:
                return self._log(host, False, f"redirect blocked: {error}")
            existing = self._pins.get(host)
            if existing is not None and existing != ips:
                return self._log(host, False,
                                 "redirect target resolution differs "
                                 "from its pin; possible DNS rebinding, "
                                 "blocked")
            self._pins[host] = ips
            return self._log(host, True,
                             "redirect target resolves publicly and "
                             "is pinned")
