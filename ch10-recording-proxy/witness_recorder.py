"""Witness recorder: hashed, credential-redacted request/response log.

Chapter: 10 (recording proxy). Pattern: independent witness recording.
Threat: agent-reported traffic is incomplete, edited, or leaks live
credentials into stored evidence; gaps in the record hide actions.
Defence: every request/response pair is sequence-numbered, hash-chained
and stored only after credential redaction; verification recomputes
hashes and reports any missing sequence numbers.
Limits: proves the recording is internally complete and unedited, not
that traffic bypassing the recorder did not happen; redaction covers
common credential shapes (headers, JSON/form/query fields, bearer/basic
auth, URL userinfo, PEM private keys, well-known token shapes, and
percent/HTML/Unicode-escaped or zero-width-obfuscated spellings of
those), so review novel formats before relying on it. Over-redaction
of credential-shaped prose is deliberate. The chain is unkeyed: anchor
the head hash (and use ``expected_count``) to catch tail truncation or
a wholesale rewrite. An empty recording verifies as empty; use
expected_count to also show traffic was recorded. Witness hashes
cover the redacted stored text (Chapter 11 checks use those pairs).
"""
import hashlib
import html
import json
import math
import re
import sys
import threading
import unicodedata
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from artex_defense.evidence import witness_hash  # noqa: E402

MAX_TEXT_CHARS = 1_000_000
_MAX_GAP_SPAN = 100_000
_MAX_PROBLEMS = 1000
_FIELDS = frozenset({"seq", "ts", "request", "response",
                     "witness", "prev", "chain"})
_HASH = re.compile(r"[0-9a-f]{64}")

# Credential field names, longest/most specific first. ``[_ -]?`` also
# catches camelCase (accessToken) under case-insensitive matching.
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

_PATTERNS = [
    # PEM private key block, terminated or not.
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
                r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S),
     "[REDACTED PRIVATE KEY]"),
    # URL userinfo: scheme://user:password@host (and //user:password@).
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/@:]+):"
                r"(?!\[REDACTED\]@)[^\s/@]+@"), r"\1:[REDACTED]@"),
    (re.compile(r"(//[^\s/@:]+):(?!\[REDACTED\]@)[^\s/@]+@"),
     r"\1:[REDACTED]@"),
    # Header / "name: value" lines, including folded continuation lines.
    (re.compile(r"(?i)(?<![A-Za-z0-9])(" + _COLON_KEYS + r")[ \t]*:[ \t]*"
                r"(?:\r?\n[ \t]+)?"
                r"(?!(?:\[REDACTED\]|(?:Bearer|Basic)[ \t]+\[REDACTED\])"
                r"[ \t]*(?:\r|\n|$))\S[^\r\n]*"),
     r"\1: [REDACTED]"),
    # Bearer / Basic credentials wherever they appear.
    (re.compile(r"(?i)\b(Bearer|Basic)[ \t]+[\"']?" + _NOT_REDACTED +
                r"[A-Za-z0-9._\-+/=~%:]+"), r"\1 [REDACTED]"),
    # JSON-ish quoted keys (single or double quotes, escaped values,
    # numeric/unquoted values). Function replacement preserves quoting.
    (re.compile(r"(?i)([\"'])(" + _KEYS + r")\1[ \t]*:[ \t]*"
                r"(?:\"(?!\[REDACTED\]\")(?:\\.|[^\"\\])+\""
                r"|'(?!\[REDACTED\]')(?:\\.|[^'\\])+'"
                r"|(?!(?:null|true|false)\b)" + _NOT_REDACTED +
                r"[A-Za-z0-9._\-+/=~%]+)"),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}: "
               f"{m.group(1)}[REDACTED]{m.group(1)}"),
    # Form / query-string fields, quoted or bare values.
    (re.compile(r"(?i)(?<![A-Za-z0-9])(" + _KEYS + r")[ \t]*=[ \t]*"
                + _NOT_REDACTED + r"(?:\"[^\"]+\"|'[^']+'|[^&\s;,\"']+)"),
     r"\1=[REDACTED]"),
    # XML element values: <password>...</password>.
    (re.compile(r"(?i)<(" + _KEYS + r")(?:\s[^>]*)?>"
                r"(?!\[REDACTED\]<)[^<]+</[^>]+>"),
     r"<\1>[REDACTED]</\1>"),
    # Multipart form fields: name="password" <blank line> value.
    (re.compile(r"(?i)(name=[\"'](?:" + _KEYS + r")[\"'][^\r\n]{0,200}"
                r"(?:\r?\n[^\r\n]{0,200}){0,3}?\r?\n\r?\n)"
                r"(?!\[REDACTED\](?:\r|\n|$))[^\r\n]+"),
     r"\1[REDACTED]"),
    # Well-known standalone token shapes.
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
     "[REDACTED]"),                                            # JWT
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),       # AWS key id
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED]"),
]

_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
# Cheap superset of every pattern trigger (including obfuscation marks):
# text with no hint cannot contain a credential shape we know, so benign
# traffic skips the full pattern list.
_HINT_FRAGMENTS = (
    "pass", "token", "secret", "auth", "cookie", "bearer", "basic",
    "api", "key", "session", "credential", "otp", "pwd", "sid",
    "private", "eyj", "akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "github_pat", "xox", "sk-", "sk_live", "sk_test", "rk_live",
    "rk_test", "aiza", "://", "@", "%", "\\u", "\\x", "&#", "&quot;",
    "&apos;", "&equals;", "&colon;")
_OBFUSCATION_HINT = re.compile(r"%|&|\\|[^\x00-\x7f]")


def _has_hint(text):
    if not text.isascii():
        return True
    lowered = text.lower()
    return any(fragment in lowered for fragment in _HINT_FRAGMENTS)


def _redact_basic(text):
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _fully_decode(text):
    """Undo obfuscation layers: NFKC, zero-widths, HTML entities,
    percent-encoding and \\uXXXX escapes, up to three rounds."""
    for _ in range(3):
        decoded = unicodedata.normalize("NFKC", text)
        decoded = "".join(
            c for c in decoded if c not in "\u200b\u200c\u200d\ufeff")
        decoded = html.unescape(decoded)
        decoded = urllib.parse.unquote(decoded, errors="replace")
        decoded = _UNICODE_ESCAPE.sub(
            lambda m: chr(int(m.group(1) or m.group(2), 16)), decoded)
        if decoded == text:
            break
        text = decoded
    return text


def redact(text):
    """Redact credential shapes. Idempotent: redact(redact(x)) == redact(x).

    If a credential only appears after decoding obfuscation (percent-,
    HTML- or Unicode-escaped, zero-width or fullwidth spellings), the
    decoded-and-redacted text is returned; otherwise the original text
    is preserved byte for byte apart from the redactions themselves.
    """
    if not isinstance(text, str):
        raise TypeError(
            f"redact() needs a string, got {type(text).__name__}; "
            "decode bytes first (WitnessRecorder.record does this)")
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError(
            f"text too large to redact safely ({len(text)} chars, "
            f"max {MAX_TEXT_CHARS}); split or truncate the evidence first")
    if not _has_hint(text):
        return text
    out = _redact_basic(text)
    if _OBFUSCATION_HINT.search(out):
        decoded = _fully_decode(out)
        if decoded != out and _has_hint(decoded) \
                and _redact_basic(decoded) != decoded:
            out = _redact_basic(decoded)
    return out


def contains_credential(text):
    """True if any known credential shape still has a live-looking value."""
    return redact(text) != text


def _finite_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


class WitnessRecorder:
    def __init__(self):
        self._records = []
        self._lock = threading.Lock()

    @property
    def records(self):
        with self._lock:
            return [dict(r) for r in self._records]

    def record(self, request, response, ts):
        if not _finite_number(ts):
            raise ValueError(f"ts must be a finite number, got {ts!r}")
        req = redact(self._as_text(request, "request"))
        resp = redact(self._as_text(response, "response"))
        with self._lock:
            if self._records and ts < self._records[-1]["ts"]:
                raise ValueError(
                    f"ts {ts!r} is before the previous record at "
                    f"{self._records[-1]['ts']!r}; timestamps must not "
                    "go backwards (check the clock)")
            prev = self._records[-1]["chain"] if self._records else "0" * 64
            rec = {"seq": len(self._records), "ts": ts, "request": req,
                   "response": resp,
                   "witness": witness_hash(req.encode(), resp.encode()),
                   "prev": prev}
            rec["chain"] = hashlib.sha256(
                json.dumps(rec, sort_keys=True).encode()).hexdigest()
            self._records.append(rec)
            return dict(rec)

    @staticmethod
    def _as_text(value, label):
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value).decode("utf-8", "replace")
        if isinstance(value, str):
            return value
        raise TypeError(
            f"{label} must be str or bytes, got {type(value).__name__}")

    @staticmethod
    def gaps(records):
        """Missing sequence numbers in an exported/imported recording."""
        if not isinstance(records, (list, tuple)):
            raise ValueError("records must be a list of record dicts")
        present = set()
        for rec in records:
            seq = rec.get("seq") if isinstance(rec, dict) else None
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                raise ValueError(
                    f"record sequence must be a non-negative integer, "
                    f"got {seq!r}")
            present.add(seq)
        if not present:
            return []
        missing = (max(present) + 1) - len(present)
        if missing > _MAX_GAP_SPAN:
            raise ValueError(
                f"sequence span implies {missing} missing records; the "
                "recording is corrupt or truncated -- refusing to "
                "enumerate the gap")
        return [i for i in range(max(present) + 1) if i not in present]

    def verify(self, records=None, expected_count=None):
        """Return (ok, problems): completeness, hashes, chain, redaction.

        Hostile imports return problems instead of raising. A truncated
        prefix verifies on its own; pass ``expected_count`` (anchored
        elsewhere) to catch missing tail records.
        """
        if records is None:
            records = self.records
        if not isinstance(records, (list, tuple)):
            return False, ["records must be a list of record dicts, got "
                           f"{type(records).__name__}"]
        problems = []
        if expected_count is not None:
            if isinstance(expected_count, bool) \
                    or not isinstance(expected_count, int) \
                    or expected_count < 0:
                return False, ["expected_count must be a non-negative "
                               "integer"]
            if len(records) != expected_count:
                problems.append(
                    f"expected {expected_count} records, got "
                    f"{len(records)} (truncated or extended recording)")
        try:
            problems += [f"missing sequence {i}" for i in self.gaps(records)]
        except ValueError as exc:
            problems.append(str(exc))
        seqs = [r.get("seq") for r in records if isinstance(r, dict)]
        seen, duplicates = set(), set()
        for seq in seqs:
            if seq in seen:
                duplicates.add(seq)
            seen.add(seq)
        problems += [f"duplicate sequence {s}" for s in sorted(
            duplicates, key=repr)]
        ordered = sorted(
            (r for r in records if isinstance(r, dict)
             and isinstance(r.get("seq"), int)
             and not isinstance(r.get("seq"), bool)),
            key=lambda r: r["seq"])
        if len(ordered) != len(records):
            problems.append("some records are not dicts with an integer seq")
        prev_chain, prev_seq, last_ts = "0" * 64, -1, None
        for rec in ordered:
            seq = rec["seq"]
            if set(rec) != _FIELDS:
                problems.append(
                    f"seq {seq}: fields {sorted(rec)} != expected "
                    f"{sorted(_FIELDS)} (missing or extra fields)")
                prev_chain, prev_seq = rec.get("chain"), seq
                continue
            if seq < 0:
                problems.append(f"seq {seq}: negative sequence number")
            if not _finite_number(rec["ts"]):
                problems.append(f"seq {seq}: ts is not a finite number")
            elif last_ts is not None and rec["ts"] < last_ts:
                problems.append(f"seq {seq}: ts goes backwards")
            else:
                last_ts = rec["ts"]
            text_ok = True
            for label in ("request", "response"):
                if not isinstance(rec[label], str) \
                        or len(rec[label]) > MAX_TEXT_CHARS:
                    problems.append(
                        f"seq {seq}: {label} is not text within the "
                        "size limit")
                    text_ok = False
            if text_ok and (contains_credential(rec["request"])
                            or contains_credential(rec["response"])):
                problems.append(
                    f"seq {seq}: unredacted credential in storage")
            if text_ok and witness_hash(
                    rec["request"].encode(),
                    rec["response"].encode()) != rec["witness"]:
                problems.append(
                    f"seq {seq}: witness hash mismatch (edited pair)")
            # Chain link is checkable wherever records are contiguous,
            # including after a gap; a gap alone does not excuse forgery.
            if seq == prev_seq + 1 and rec["prev"] != prev_chain:
                problems.append(f"seq {seq}: broken chain link")
            body = {k: v for k, v in rec.items() if k != "chain"}
            try:
                digest = hashlib.sha256(
                    json.dumps(body, sort_keys=True).encode()).hexdigest()
            except (TypeError, ValueError):
                digest = None
            if not isinstance(rec["chain"], str) \
                    or not _HASH.fullmatch(rec["chain"]) \
                    or digest != rec["chain"]:
                problems.append(
                    f"seq {seq}: chain hash mismatch (record edited)")
            prev_chain, prev_seq = rec["chain"], seq
            if len(problems) > _MAX_PROBLEMS:
                problems.append("further problems omitted")
                break
        return (not problems), problems
