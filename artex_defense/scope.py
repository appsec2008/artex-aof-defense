"""Authorization scope checker.

Chapter: shared (used by Ch. 4, 15, 21). Threat: an agent acts on assets
outside the written authorization. Defence: deny-by-default matching of
hostnames/IPs against an explicit allow-list with expiry. Targets must be
one plain hostname or IP literal: strings carrying userinfo, a port, a
path, whitespace or an encoded IP form (``2130706433``, ``0x0a010203``,
``010.1.2.3``) are denied, because a downstream resolver/fetcher might
parse them as a different host than the one that was checked. Limits:
name matching only; pair with dial-time pinning (Ch. 15) against DNS
rebinding. A ``*`` pattern authorizes every syntactically valid host;
write it only if that is really the authorization.  Matching is
fnmatch: ``*`` crosses dots, so ``*.example.com`` also authorizes
``a.b.example.com`` -- write exact hosts if deep subdomains are not
authorized.  IDN names are punycode-encoded on both sides (pattern and
target), so a Unicode pattern and a punycode target agree, as they must
when composed with the Ch. 4 gate.  An IP literal in ``hosts`` is
refused at construction (it could never match; use ``networks``).
``expires_at=None`` (the default) means the authorization never
expires, and a check at exactly ``expires_at`` still allows -- expiry
bites after that instant.  Set an expiry, and set it early.
"""
import ipaddress
import math
import re
import time
from fnmatch import fnmatchcase

# One DNS label: letters/digits/underscore inside, no leading/trailing
# hyphen. Underscore leads are real (_dmarc). Unicode letters are kept
# so IDN names written in Unicode still match; Ch. 21 additionally
# requires punycode before any lookup.
_LABEL = r"[^\W_](?:[\w-]*[^\W_])?|_[\w-]*[^\W_]|_"
_HOSTNAME_RE = re.compile(
    r"^(?:%s)(?:\.(?:%s))*$" % (_LABEL, _LABEL), re.UNICODE)
_PATTERN_RE = re.compile(r"^[\w.*?\-\[\]]+$", re.UNICODE)
_ENCODED_IP_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+(?:\.[0-9]+)*)$")


def _valid_hostname(host):
    return (0 < len(host) <= 253 and ".." not in host
            and all(len(label) <= 63 for label in host.split("."))
            and _HOSTNAME_RE.match(host) is not None)


class Scope:
    def __init__(self, hosts=(), networks=(), expires_at=None):
        if isinstance(hosts, (str, bytes)):
            raise ValueError(
                "hosts must be a list of host patterns, not one string; "
                f"did you mean hosts=[{hosts!r}]?")
        if isinstance(networks, (str, bytes)):
            raise ValueError(
                "networks must be a list of CIDR strings, not one "
                f"string; did you mean networks=[{networks!r}]?")
        self.hosts = []
        for pattern in hosts:
            if not isinstance(pattern, str) or not pattern.strip():
                raise ValueError(f"host pattern must be text: {pattern!r}")
            normalized = pattern.strip().lower().rstrip(".")
            if not _PATTERN_RE.match(normalized):
                raise ValueError(
                    f"host pattern {pattern!r} is not a plain hostname "
                    "pattern (no scheme, port, path or userinfo)")
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                pass
            else:
                raise ValueError(
                    f"host pattern {pattern!r} is an IP literal and "
                    "would never match (IP targets are checked against "
                    f"networks); use networks=[{normalized + '/32'!r}] "
                    "or the authorized CIDR instead")
            labels = normalized.split(".")
            if all(label == "*" or label.isdigit() for label in labels):
                raise ValueError(
                    f"host pattern {pattern!r} looks like an IP pattern "
                    "and would never match (IP targets are checked "
                    "against networks); use networks=[...] with a CIDR "
                    "instead")
            encoded = []
            for label in labels:
                if any(ch in label for ch in "*?[]"):
                    encoded.append(label)   # wildcard label: fnmatch text
                    continue
                try:
                    encoded.append(label.encode("idna").decode("ascii"))
                except (UnicodeError, ValueError):
                    raise ValueError(
                        f"host pattern {pattern!r} has a label that is "
                        "not a valid DNS/IDN label") from None
            self.hosts.append(".".join(encoded))
        self.networks = []
        for network in networks:
            if not isinstance(network, str):
                # ip_network(0) is 0.0.0.0/0: an int would silently
                # authorize everything.
                raise ValueError(
                    f"network must be a CIDR string: {network!r}")
            self.networks.append(ipaddress.ip_network(network))
        if expires_at is not None and (
                isinstance(expires_at, bool)
                or not isinstance(expires_at, (int, float))
                or not math.isfinite(expires_at)):
            raise ValueError("expires_at must be a finite epoch time")
        self.expires_at = expires_at

    def allows(self, target, now=None):
        if self.expires_at is not None:
            moment = time.time() if now is None else now
            if (isinstance(moment, bool)
                    or not isinstance(moment, (int, float))
                    or not math.isfinite(moment)):
                return False, "invalid time; scope check fails closed"
            if moment > self.expires_at:
                return False, "scope expired"
        if not isinstance(target, str) or not target.strip():
            return False, "target is not a hostname or IP literal"
        t = target.strip().lower()
        if "%" in t:
            return False, ("target contains '%' (zone id or percent-"
                           "encoding); refused")
        if t.endswith("."):
            t = t[:-1]                      # one FQDN root dot is fine
        if not t or t.endswith("."):
            return False, "malformed hostname"
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            ip = None
        if ip is not None:
            candidates = [ip]
            mapped = getattr(ip, "ipv4_mapped", None)
            if mapped is not None:
                candidates.append(mapped)
            for candidate in candidates:
                for network in self.networks:
                    if (candidate.version == network.version
                            and candidate in network):
                        return True, "ip in authorized network"
            return False, "ip not in authorized network"
        if _ENCODED_IP_RE.match(t):
            return False, ("encoded IP form is not accepted; use a plain "
                           "IP literal or hostname")
        if not _valid_hostname(t):
            return False, "malformed hostname"
        try:
            t = ".".join(label.encode("idna").decode("ascii")
                         for label in t.split("."))
        except (UnicodeError, ValueError):
            return False, "malformed hostname"
        for pattern in self.hosts:
            if fnmatchcase(t, pattern):
                return True, f"matches {pattern}"
        return False, "not in authorized scope"
