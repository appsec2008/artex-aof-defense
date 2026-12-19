"""Hash-chained append-only audit log.

Chapter: shared (used by Ch. 10, 11, 16, 23). Threat: an agent or operator
rewrites history after an incident. Defence: every record carries the
SHA-256 of the previous record, so edits break the chain detectably.
Appends are lock-guarded (concurrent writers cannot fork the chain) and
details are deep-copied, so a caller mutating its dict afterwards does
not corrupt the record. Limits: detects tampering, does not prevent it.
A truncated log is still a valid prefix, and a wholly rewritten log can
recompute its own chain: anchor ``head`` (and the record count)
externally and pass them back as ``verify(expected_head=...,
expected_len=...)`` for truncation/replacement detection.
"""
import copy
import hashlib
import json
import math
import threading
import time

_FIELDS = {"seq", "ts", "actor", "action", "detail", "prev", "hash"}


def _digest(body):
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()


def _check_detail(detail):
    if detail is None:
        return {}
    if not isinstance(detail, dict):
        raise ValueError(
            f"audit detail must be a dict, got {type(detail).__name__}")
    try:
        json.dumps(detail, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"audit detail must be JSON data with string keys: {exc}"
        ) from None
    def check_keys(value, depth=0):
        if depth > 100:
            raise ValueError("audit detail is nested too deeply")
        if isinstance(value, dict):
            if any(not isinstance(k, str) for k in value):
                raise ValueError("audit detail keys must be strings")
            for item in value.values():
                check_keys(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                check_keys(item, depth + 1)
        elif isinstance(value, tuple):
            # JSON has no tuple: (1, 2) and [1, 2] would hash alike
            # here but reload as different types.  Say which you mean.
            raise ValueError(
                "audit detail must be JSON data; convert tuples to "
                "lists explicitly")
    check_keys(detail)
    return copy.deepcopy(detail)


class AuditLog:
    def __init__(self):
        self.records = []
        self._lock = threading.Lock()

    @property
    def head(self):
        """Hash of the last record (the value to anchor externally)."""
        with self._lock:
            return self.records[-1]["hash"] if self.records else "0" * 64

    def append(self, actor, action, detail=None, ts=None):
        for name, value in (("actor", actor), ("action", action)):
            if not isinstance(value, str) or not value.strip() \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
                raise ValueError(
                    f"audit {name} must be one line of text: {value!r}")
        moment = time.time() if ts is None else ts
        if isinstance(moment, bool) \
                or not isinstance(moment, (int, float)) \
                or not math.isfinite(moment):
            raise ValueError("audit ts must be a finite epoch time")
        clean_detail = _check_detail(detail)
        with self._lock:
            prev = self.records[-1]["hash"] if self.records else "0" * 64
            rec = {"seq": len(self.records), "ts": moment,
                   "actor": actor, "action": action,
                   "detail": clean_detail, "prev": prev}
            rec["hash"] = _digest(rec)
            self.records.append(rec)
            return copy.deepcopy(rec)

    def verify(self, expected_head=None, expected_len=None):
        """(True, None) if the chain is intact, else (False, index).

        Malformed records verify as False at their index; verification
        of a hostile log never raises. Pass ``expected_head`` /
        ``expected_len`` (anchored earlier) to also detect truncation
        or wholesale replacement.
        """
        if expected_len is not None and (
                isinstance(expected_len, bool)
                or not isinstance(expected_len, int)
                or expected_len < 0):
            return False, 0
        if expected_head is not None \
                and not isinstance(expected_head, str):
            return False, 0
        with self._lock:
            records = copy.deepcopy(self.records)
        if expected_len is not None and len(records) != expected_len:
            return False, min(len(records), expected_len)
        prev = "0" * 64
        for i, rec in enumerate(records):
            if not isinstance(rec, dict) or set(rec) != _FIELDS:
                return False, i
            if rec["prev"] != prev or rec["seq"] != i:
                return False, i
            if not isinstance(rec["hash"], str):
                return False, i
            body = {k: v for k, v in rec.items() if k != "hash"}
            try:
                digest = _digest(body)
            except (TypeError, ValueError):
                return False, i
            if digest != rec["hash"]:
                return False, i
            prev = rec["hash"]
        if expected_head is not None and prev != expected_head:
            return False, len(records) - 1 if records else 0
        return True, None
