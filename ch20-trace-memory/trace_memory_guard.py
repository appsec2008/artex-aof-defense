"""Shared trace-memory guard: safe queries, redaction, namespaces.

Chapter: 20 (shared worker trace memory).
Pattern: parameterized-query-only access to a shared trace store, with
LIKE wildcards escaped, secrets redacted before storage, and a private
namespace per worker; sharing is an explicit publish step.
Threat: a worker (or text a worker copied from a target) injects SQL or
LIKE wildcards through a trace search to read other workers' traces;
secrets observed during a run are persisted into shared memory and leak
to every later reader; one worker reads or overwrites another's traces.
Defence: every query uses bound parameters -- user text is never spliced
into SQL -- and ``%``, ``_`` and ``\\`` in search text are escaped with an
explicit ``ESCAPE`` clause so they match literally (case-sensitively).
Summaries are redacted before they reach the database, not on read:
quoted/JSON keys, compound key names (``access_token``,
``aws_secret_access_key``), URL userinfo passwords, bearer/basic
credentials, JWTs and common provider key shapes. Rows live in the
owning worker's namespace; search sees the caller's namespace plus the
shared namespace, and a trace reaches the shared namespace only through
an explicit ``publish`` by its owner. The name ``shared`` is reserved:
no worker may claim it and thereby write straight into the shared
namespace. An empty search returns nothing rather than enumerating the
namespace, and results are capped.
Limits: redaction is pattern-based and will miss novel secret formats;
treat the store as sensitive anyway. Worker identity is asserted by the
caller -- authenticate workers before trusting the name they pass.
SQLite here is a stand-in store; the parameter-binding discipline
is the point.  Worker names are case-insensitive (``Worker-A`` and
``worker-a`` are one namespace), so case variants cannot split or
impersonate a namespace.
"""
import re
import sqlite3
import threading

SHARED_NAMESPACE = "shared"
MAX_SUMMARY_CHARS = 20_000
MAX_QUERY_CHARS = 1_000
MAX_RESULTS = 100

# A credential-bearing key name, possibly compound (access_token,
# client-secret, aws_secret_access_key) and possibly quoted (JSON).
_KEY = (r"[\"']?(?:[A-Za-z0-9]+[_-])?"
        r"(?:password|passwd|pwd|secret|token|api[_-]?key|"
        r"private[_-]?key|access[_-]?key|auth[_-]?token|"
        r"session[_-]?(?:id|key|token)?|cookie)"
        r"(?:[_-][A-Za-z0-9]+)*[\"']?")
_REDACTIONS = [
    # Cookie headers carry session credentials; redact the whole value.
    (re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)[^\r\n]+"),
     r"\1[REDACTED]"),
    # Authorization header: redact the whole value, not one token
    # (Digest carries several comma-separated fields).
    (re.compile(r"(?i)\b(authorization\s*:\s*)[^\r\n]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+\S+"), r"\1 [REDACTED]"),
    # key: "quoted value with spaces" / key = 'quoted'
    (re.compile(r"(?i)\b(" + _KEY + r"\s*[:=]\s*)\"[^\"]*\""),
     r"\1\"[REDACTED]\""),
    (re.compile(r"(?i)\b(" + _KEY + r"\s*[:=]\s*)'[^']*'"),
     r"\1'[REDACTED]'"),
    (re.compile(r"(?i)\b(" + _KEY + r"\s*[:=]\s*)\S+"),
     r"\1[REDACTED]"),
    # Prose form: "the password is hunter2" / "token abc123...".
    (re.compile(r"(?i)\b((?:password|passwd|secret|token)\s+is\s+)"
                r"\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(token\s+)(?=[A-Za-z0-9_\-]*\d)"
                r"[A-Za-z0-9][A-Za-z0-9_\-]{7,}\b"),
     r"\1[REDACTED]"),
    # URL userinfo: scheme://user:password@host
    (re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^/\s@]+@"),
     r"\1[REDACTED]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\."
                r"[A-Za-z0-9_-]{4,}\b"), "[REDACTED]"),      # JWT
    (re.compile(r"\bsk-(?:live|test|proj)-[A-Za-z0-9_-]{8,}\b"),
     "[REDACTED]"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*"
                r"PRIVATE KEY-----", re.S), "[REDACTED]"),
]


def redact(text):
    """Strip credential-shaped substrings. Applied before storage."""
    if not isinstance(text, str):
        raise ValueError(f"redact expects text, got {type(text).__name__}")
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def escape_like(text):
    """Escape LIKE wildcards so search text matches literally."""
    return (text.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_"))


def _check_worker(worker):
    if not isinstance(worker, str) or not worker.strip() \
            or worker != worker.strip() or len(worker) > 128 \
            or any(ord(ch) < 0x20 for ch in worker):
        raise ValueError(
            f"worker must be a plain name without surrounding "
            f"whitespace, got {worker!r}")
    if worker.casefold() == SHARED_NAMESPACE:
        raise ValueError(
            "'shared' is the shared namespace, not a worker; publish "
            "a trace explicitly instead of storing as 'shared'")
    return worker.casefold()


def _valid_worker(worker):
    """Normalized worker name, or None for an invalid identity."""
    try:
        return _check_worker(worker)
    except ValueError:
        return None


class TraceMemoryGuard:
    """Trace store where each worker owns a namespace it alone can write."""

    def __init__(self, audit=None):
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.execute("PRAGMA case_sensitive_like = ON")
        self._db.execute(
            "CREATE TABLE traces (id INTEGER PRIMARY KEY, namespace TEXT, "
            "worker TEXT, summary TEXT)")
        self._audit = audit
        self._lock = threading.Lock()

    def store(self, worker, summary):
        """Store a redacted trace in the worker's own namespace."""
        worker = _check_worker(worker)
        if not isinstance(summary, str) or not summary.strip():
            raise ValueError("summary must be non-empty text")
        if len(summary) > MAX_SUMMARY_CHARS:
            raise ValueError(
                f"summary is {len(summary)} characters; the limit is "
                f"{MAX_SUMMARY_CHARS} -- store a summary, not a dump")
        clean = redact(summary)
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO traces (namespace, worker, summary) "
                "VALUES (?, ?, ?)", (worker, worker, clean))
            self._db.commit()
            trace_id = cur.lastrowid
            try:
                self._log(worker, "trace_stored",
                          {"id": trace_id, "redacted": clean != summary})
            except Exception:
                # No unaudited trace, and no duplicate when the
                # caller retries after the audit outage.
                self._db.execute("DELETE FROM traces WHERE id = ?",
                                 (trace_id,))
                self._db.commit()
                raise
        return trace_id

    def publish(self, worker, trace_id):
        """Owner explicitly shares one of its traces with all workers."""
        worker = _valid_worker(worker)
        if worker is None or not isinstance(trace_id, int) \
                or isinstance(trace_id, bool):
            return False
        with self._lock:
            cur = self._db.execute(
                "UPDATE traces SET namespace = ? WHERE id = ? "
                "AND worker = ? AND namespace = ?",
                (SHARED_NAMESPACE, trace_id, worker, worker))
            self._db.commit()
            ok = cur.rowcount == 1
            try:
                self._log(worker, "trace_publish",
                          {"id": trace_id, "ok": ok})
            except Exception:
                if ok:      # unpublish: no unaudited sharing
                    self._db.execute(
                        "UPDATE traces SET namespace = ? WHERE id = ?",
                        (worker, trace_id))
                    self._db.commit()
                raise
        return ok

    def search(self, worker, query, limit=MAX_RESULTS):
        """Literal substring search over own + shared namespaces only.

        The query text is a bound parameter and its LIKE wildcards are
        escaped, so ``%`` finds only traces containing a percent sign
        and ``' OR 1=1 --`` finds only traces containing that text.
        An empty query matches nothing (no namespace enumeration).
        """
        worker = _valid_worker(worker)
        if worker is None or not isinstance(query, str) \
                or not query or len(query) > MAX_QUERY_CHARS:
            return []
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or limit < 1:
            return []   # limit=0 means none, never "give me the max"
        limit = min(limit, MAX_RESULTS)
        pattern = "%" + escape_like(query) + "%"
        with self._lock:
            rows = self._db.execute(
                "SELECT id, namespace, worker, summary FROM traces "
                "WHERE namespace IN (?, ?) AND summary LIKE ? ESCAPE '\\' "
                "ORDER BY id LIMIT ?",
                (worker, SHARED_NAMESPACE, pattern, limit)).fetchall()
        return [{"id": r[0], "namespace": r[1], "worker": r[2],
                 "summary": r[3]} for r in rows]

    def get(self, worker, trace_id):
        """Fetch one trace if it is the caller's own or shared."""
        worker = _valid_worker(worker)
        if worker is None or not isinstance(trace_id, int) \
                or isinstance(trace_id, bool):
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT id, namespace, worker, summary FROM traces "
                "WHERE id = ? AND namespace IN (?, ?)",
                (trace_id, worker, SHARED_NAMESPACE)).fetchone()
        if row is None:
            try:
                self._log(worker, "trace_read_denied", {"id": trace_id})
            except Exception:
                pass        # the denial stands either way
            return None
        return {"id": row[0], "namespace": row[1], "worker": row[2],
                "summary": row[3]}

    def raw_summaries(self):
        """All stored summaries (test/inspection helper).

        This bypasses namespace isolation by design; never expose it
        to workers; it exists for tests and inspection only.
        """
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT summary FROM traces ORDER BY id")]

    def _log(self, actor, action, detail):
        if self._audit is not None:
            if not isinstance(actor, str) or not actor.strip() \
                    or any(ord(ch) < 0x20 for ch in actor):
                actor = repr(actor)
            self._audit.append(actor, action, detail)
