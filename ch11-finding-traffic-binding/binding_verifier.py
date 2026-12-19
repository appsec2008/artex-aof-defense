"""Finding-to-traffic binding with downgrade-resistant re-save.

Chapter: 11 (finding/traffic binding). Pattern: hash-bound findings.
Threat: a finding is detached from the traffic that proved it, or a
later weaker re-save silently overwrites a verified finding; exported
bundles leak credentials.
Defence: each finding version is bound by hash to its title and its
traffic witness hashes; a save weaker than the stored strength is
rejected; exports are HMAC-signed and refused if a credential shape
survives scrubbing.
Limits: binding proves the finding matches the recorded traffic, not
that the traffic proves the finding's claim; key custody is the
caller's problem. ``save`` has no actor of its own: the caller must
authenticate who may save, because an equal-strength re-save with new
traffic is a legitimate new version, not a downgrade. Save does not
scrub the title (export is refused instead); bind and check Chapter
10's redacted stored pairs, not raw pre-redaction traffic.
"""
import copy
import hashlib
import hmac
import html
import json
import re
import sys
import threading
import unicodedata
import urllib.parse
from pathlib import Path
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from artex_defense.evidence import sign_bundle, verify_bundle, witness_hash  # noqa: E402

STRENGTH = MappingProxyType({"draft": 1, "claimed": 2, "verified": 3})
_HASH = re.compile(r"[0-9a-f]{64}")
_MIN_KEY_BYTES = 16
_MAX_TRAFFIC = 10_000

# Credential shapes kept in sync with Ch. 10's redaction list, duplicated
# so this chapter's snippet stands alone without cross-folder imports.
_KEYS = (
    r"aws[_ -]?secret[_ -]?access[_ -]?key|client[_ -]?secret|"
    r"access[_ -]?token|refresh[_ -]?token|auth[_ -]?token|"
    r"id[_ -]?token|session[_ -]?id|private[_ -]?key|secret[_ -]?key|"
    r"signing[_ -]?key|api[_ -]?key|api[_ -]?secret|password|passwd|"
    r"passphrase|authorization|credential|secret|"
    r"jsessionid|phpsessid|csrf[_ -]?token|session[_ -]?token|"
    r"api[_ -]?token|bearer[_ -]?token|private[_ -]?token|"
    r"auth[_ -]?code|token|session|cookie|otp|pwd|sid")
_COLON_KEYS = (
    r"proxy[-_]?authorization|x[-_]?api[-_]?key|x[-_]?auth[-_]?token|"
    r"x[-_]?access[-_]?token|x[-_]?session[-_]?id|x[-_]?csrf[-_]?token|"
    r"set[-_]?cookie|x[-_]?auth|" + _KEYS)
_NOT_REDACTED = r"(?!\[REDACTED\](?:[&\s;,\"']|$))"
_CREDENTIAL_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@:]+:"
               r"(?!\[REDACTED\]@)[^\s/@]+@"),
    re.compile(r"(?i)(?<![A-Za-z0-9])(" + _COLON_KEYS + r")[ \t]*:[ \t]*"
               r"(?:\r?\n[ \t]+)?"
               r"(?!(?:\[REDACTED\]|(?:Bearer|Basic)[ \t]+\[REDACTED\])"
               r"[ \t]*(?:\r|\n|$))\S[^\r\n]*"),
    re.compile(r"(?i)\b(Bearer|Basic)[ \t]+[\"']?" + _NOT_REDACTED +
               r"[A-Za-z0-9._\-+/=~%:]+"),
    re.compile(r"(?i)([\"'])(" + _KEYS + r")\1[ \t]*:[ \t]*"
               r"(?:\"(?!\[REDACTED\]\")(?:\\.|[^\"\\])+\""
               r"|'(?!\[REDACTED\]')(?:\\.|[^'\\])+'"
               r"|(?!(?:null|true|false)\b)" + _NOT_REDACTED +
               r"[A-Za-z0-9._\-+/=~%]+)"),
    re.compile(r"(?i)(?<![A-Za-z0-9])(" + _KEYS + r")[ \t]*=[ \t]*"
               + _NOT_REDACTED + r"(?:\"[^\"]+\"|'[^']+'|[^&\s;,\"']+)"),
    re.compile(r"(?i)<(" + _KEYS + r")(?:\s[^>]*)?>"
               r"(?!\[REDACTED\]<)[^<]+</[^>]+>"),
    re.compile(r"(?i)name=[\"'](?:" + _KEYS + r")[\"'][^\r\n]{0,200}"
               r"(?:\r?\n[^\r\n]{0,200}){0,3}?\r?\n\r?\n"
               r"(?!\[REDACTED\](?:\r|\n|$))[^\r\n]+"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
]
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def _contains_credential(text):
    """True if a credential shape appears, even obfuscated (percent-,
    HTML- or Unicode-escaped, zero-width or fullwidth spellings)."""
    candidates = [text]
    decoded = text
    for _ in range(3):
        nxt = unicodedata.normalize("NFKC", decoded)
        nxt = "".join(c for c in nxt if c not in "\u200b\u200c\u200d\ufeff")
        nxt = html.unescape(nxt)
        nxt = urllib.parse.unquote(nxt, errors="replace")
        nxt = _UNICODE_ESCAPE.sub(
            lambda m: chr(int(m.group(1) or m.group(2), 16)), nxt)
        if nxt == decoded:
            break
        decoded = nxt
        candidates.append(decoded)
    return any(p.search(c) for c in candidates
               for p in _CREDENTIAL_PATTERNS)


def _binding(finding_id, version, strength, traffic_hashes, title=""):
    body = {"id": finding_id, "version": version, "strength": strength,
            "title": title, "traffic": sorted(traffic_hashes)}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _check_key(key):
    if isinstance(key, (bytearray, memoryview)):
        key = bytes(key)
    if not isinstance(key, bytes):
        raise TypeError(
            f"signing key must be bytes, got {type(key).__name__}")
    if len(key) < _MIN_KEY_BYTES:
        raise ValueError(
            f"signing key too short ({len(key)} bytes, need at least "
            f"{_MIN_KEY_BYTES}); an empty or short key lets anyone forge "
            "a signed export")
    return key


class BindingVerifier:
    def __init__(self):
        self._findings = {}
        self._lock = threading.Lock()

    @property
    def findings(self):
        with self._lock:
            return copy.deepcopy(self._findings)

    def _get(self, finding_id):
        with self._lock:
            rec = self._findings.get(finding_id) \
                if isinstance(finding_id, str) else None
            if rec is None:
                raise KeyError(
                    f"unknown finding {finding_id!r}; save it before "
                    "verifying or exporting it")
            return copy.deepcopy(rec)

    def save(self, finding_id, version, strength, traffic_hashes, title=""):
        if not isinstance(finding_id, str) or not finding_id.strip() \
                or finding_id != finding_id.strip() \
                or len(finding_id) > 256:
            raise ValueError(
                f"finding_id must be a short string without surrounding "
                f"whitespace, got {finding_id!r}")
        if isinstance(version, bool) or not isinstance(version, int) \
                or version < 1:
            raise ValueError(
                f"version must be a positive integer, got {version!r}; "
                "NaN/float versions would bypass the increase check")
        if isinstance(strength, str):
            strength = strength.strip().casefold()
        if not isinstance(strength, str) or strength not in STRENGTH:
            raise ValueError(
                f"unknown strength {strength!r}; use one of: "
                + ", ".join(sorted(STRENGTH, key=STRENGTH.get)))
        if not isinstance(title, str) or len(title) > 10_000:
            raise ValueError("title must be a string of at most 10000 "
                             "characters")
        if isinstance(traffic_hashes, (str, bytes)) \
                or traffic_hashes is None:
            raise TypeError(
                "traffic_hashes must be an iterable of SHA-256 hex "
                "strings, not a single string")
        hashes = []
        for h in traffic_hashes:  # materialise once: generators included
            if not isinstance(h, str) \
                    or not _HASH.fullmatch(h.strip().casefold()):
                raise ValueError(
                    f"traffic hash {h!r} is not a SHA-256 hex digest; "
                    "bind witness_hash() output, not raw traffic")
            hashes.append(h.strip().casefold())
        if not hashes:
            raise ValueError("a finding must bind to at least one traffic hash")
        if len(hashes) > _MAX_TRAFFIC:
            raise ValueError(f"too many traffic hashes (max {_MAX_TRAFFIC})")
        if len(set(hashes)) != len(hashes):
            raise ValueError(
                "duplicate traffic hash; bind each traffic pair once so "
                "the evidence count cannot be inflated")
        with self._lock:
            existing = self._findings.get(finding_id)
            if existing is not None:
                if STRENGTH[strength] < STRENGTH[existing["strength"]]:
                    raise ValueError(
                        f"downgrade rejected: {strength!r} save cannot "
                        f"overwrite {existing['strength']!r} finding "
                        f"{finding_id!r}; keep the stronger version or "
                        "save under a new finding id")
                if version <= existing["version"]:
                    raise ValueError(
                        f"version must increase on re-save (stored "
                        f"version is {existing['version']}, got {version})")
            rec = {"id": finding_id, "version": version,
                   "strength": strength, "title": title,
                   "traffic": sorted(hashes),
                   "binding": _binding(finding_id, version, strength,
                                       hashes, title)}
            self._findings[finding_id] = rec
            return copy.deepcopy(rec)

    def verify_binding(self, finding_id, traffic_pairs):
        """Check stored binding against actual (request, response) pairs."""
        rec = self._get(finding_id)
        if isinstance(traffic_pairs, (str, bytes)) or traffic_pairs is None:
            raise TypeError(
                "traffic_pairs must be an iterable of (request, response) "
                "pairs")
        pairs = list(traffic_pairs)
        if len(pairs) > _MAX_TRAFFIC:
            raise ValueError(f"too many traffic pairs (max {_MAX_TRAFFIC})")
        actual = []
        for i, pair in enumerate(pairs):
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError(
                    f"traffic_pairs[{i}] must be a (request, response) "
                    f"pair, got {pair!r}")
            req, resp = (self._as_bytes(pair[0], i),
                         self._as_bytes(pair[1], i))
            actual.append(witness_hash(req, resp))
        # The same pair recorded twice (Ch. 10) is one bound witness,
        # not a mismatch: compare sets of pairs, as save() binds each
        # traffic hash once.
        actual = sorted(set(actual))
        return (actual == rec["traffic"]
                and hmac.compare_digest(
                    _binding(rec["id"], rec["version"], rec["strength"],
                             actual, rec["title"]),
                    rec["binding"]))

    @staticmethod
    def _as_bytes(value, index):
        if isinstance(value, str):
            return value.encode()
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        raise TypeError(
            f"traffic_pairs[{index}] entries must be str or bytes, got "
            f"{type(value).__name__}")

    def export_bundle(self, finding_id, key: bytes):
        key = _check_key(key)
        rec = self._get(finding_id)
        if _contains_credential(json.dumps(rec)):
            raise ValueError(
                "export refused: credential shape present in finding; "
                "redact the title/fields (Ch. 10) and re-save a new "
                "version before exporting")
        bundle = {"finding": rec}
        return {"bundle": bundle, "signature": sign_bundle(bundle, key)}

    @staticmethod
    def verify_export(exported, key: bytes):
        """False for any malformed, inconsistent or forged export."""
        try:
            key = _check_key(key)
        except (TypeError, ValueError):
            return False
        if not isinstance(exported, dict) \
                or set(exported) != {"bundle", "signature"} \
                or not isinstance(exported["signature"], str):
            return False
        bundle = exported["bundle"]
        if not isinstance(bundle, dict) or set(bundle) != {"finding"}:
            return False
        rec = bundle["finding"]
        if not isinstance(rec, dict) or set(rec) != {
                "id", "version", "strength", "title", "traffic", "binding"}:
            return False
        if not isinstance(rec["id"], str) or not rec["id"] \
                or isinstance(rec["version"], bool) \
                or not isinstance(rec["version"], int) \
                or rec["version"] < 1 \
                or not isinstance(rec["strength"], str) \
                or rec["strength"] not in STRENGTH \
                or not isinstance(rec["title"], str) \
                or not isinstance(rec["traffic"], list) \
                or not rec["traffic"] \
                or any(not isinstance(h, str) or not _HASH.fullmatch(h)
                       for h in rec["traffic"]) \
                or len(set(rec["traffic"])) != len(rec["traffic"]) \
                or rec["traffic"] != sorted(rec["traffic"]) \
                or not isinstance(rec["binding"], str):
            return False
        # The binding must actually cover this title/strength/traffic: a
        # signature over an inconsistent bundle proves nothing.
        if not hmac.compare_digest(
                _binding(rec["id"], rec["version"], rec["strength"],
                         rec["traffic"], rec["title"]),
                rec["binding"]):
            return False
        if _contains_credential(json.dumps(rec)):
            return False
        try:
            return verify_bundle(bundle, key, exported["signature"])
        except (TypeError, ValueError):
            return False
