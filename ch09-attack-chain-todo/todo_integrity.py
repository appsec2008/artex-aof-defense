"""Durable todo integrity for multi-step (attack-chain) task plans.

Chapter: 9 (attack-chain todo). Pattern: hash-chained todo transitions.
Threat: steps are silently skipped, reordered, or rewritten after the
fact; or a quiet-mode agent stalls forever with no progress and no alert.
Defence: each transition is hash-chained to its predecessor and must be
the next expected step; imported logs are re-verified for gaps, skips
and reordering; a starvation detector alerts when no progress lands
within a configured window.
Limits: detects tampering and stalls, does not prevent them; the hash
chain is unkeyed, so an attacker who can rewrite the whole log can
recompute it -- anchor the head hash and timestamps externally if
storage or clock trust matters. ``verify()`` proves integrity of the
records supplied, not completeness: pass ``require_complete=True`` (or
anchor the head) to catch a truncated tail. Each planned step needs
its own visible name; duplicate or blank-looking step names and
blank-looking actors are rejected.
"""
import hashlib
import json
import math
import re
import threading
import unicodedata

_HASH = re.compile(r"[0-9a-f]{64}")
_FIELDS = frozenset({"seq", "step", "actor", "ts", "prev", "hash"})
_MAX_STEPS = 10_000


def _hash(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _visible(value):
    """True if a name has visible characters (not zero-width only)."""
    text = unicodedata.normalize("NFKC", value)
    text = "".join(c for c in text if c not in "\u200b\u200c\u200d\ufeff")
    return bool(text.strip())


def _finite_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


class TodoChain:
    def __init__(self, steps, quiet_window_seconds=3600, created_at=0.0):
        if isinstance(steps, (str, bytes)) or steps is None:
            raise TypeError(
                "steps must be an iterable of step names, not a string "
                "(a string would become one step per character)")
        steps = list(steps)
        if not steps:
            raise ValueError("a todo chain needs at least one step")
        if len(steps) > _MAX_STEPS:
            raise ValueError(f"too many steps (max {_MAX_STEPS})")
        for step in steps:
            if not isinstance(step, str) or not _visible(step) \
                    or len(step) > 1000:
                raise ValueError(f"invalid step name {step!r}")
        if len(set(steps)) != len(steps):
            raise ValueError(
                "duplicate step name in plan; each step needs its own "
                "name so a repeated completion cannot look like "
                "progress (rename the second occurrence, e.g. "
                "'test-again')")
        if not _finite_number(quiet_window_seconds) \
                or quiet_window_seconds < 0:
            raise ValueError(
                "quiet_window_seconds must be a finite number >= 0, got "
                f"{quiet_window_seconds!r}; NaN/infinity would silence "
                "the starvation detector")
        if not _finite_number(created_at):
            raise ValueError(
                f"created_at must be a finite number, got {created_at!r}")
        self._steps = tuple(steps)
        self._quiet_window = quiet_window_seconds
        self._created_at = created_at
        self._records = []
        self._lock = threading.Lock()

    @property
    def steps(self):
        return list(self._steps)

    @property
    def quiet_window(self):
        return self._quiet_window

    @property
    def created_at(self):
        return self._created_at

    @property
    def records(self):
        # Copies: appending to or editing the returned list must not
        # fabricate progress in the real chain.
        with self._lock:
            return [dict(r) for r in self._records]

    @property
    def complete(self):
        with self._lock:
            return len(self._records) == len(self._steps)

    @property
    def next_step(self):
        with self._lock:
            if len(self._records) == len(self._steps):
                return None
            return self._steps[len(self._records)]

    def advance(self, step, actor, ts):
        """Record completion of the next expected step; reject skips/repeats."""
        if not isinstance(actor, str) or not _visible(actor) \
                or len(actor) > 256:
            raise ValueError("actor must be a non-empty string naming who "
                             "completed the step")
        if not _finite_number(ts):
            raise ValueError(
                f"ts must be a finite number, got {ts!r}")
        with self._lock:
            if len(self._records) == len(self._steps):
                raise ValueError("todo chain already complete")
            expected = self._steps[len(self._records)]
            if step != expected:
                raise ValueError(
                    f"out-of-order step {step!r}; expected {expected!r} "
                    "(skipped or reordered steps are rejected)")
            last_ts = self._records[-1]["ts"] if self._records \
                else self._created_at
            if ts < last_ts:
                raise ValueError(
                    f"ts {ts!r} is before the previous record/creation "
                    f"time {last_ts!r}; timestamps must not go backwards "
                    "(check the clock, or anchor times externally)")
            prev = self._records[-1]["hash"] if self._records else "0" * 64
            rec = {"seq": len(self._records), "step": step,
                   "actor": actor.strip(), "ts": ts, "prev": prev}
            rec["hash"] = _hash(rec)
            self._records.append(rec)
            return dict(rec)

    def verify(self, records=None, require_complete=False):
        """Return (ok, problems). Catches edits, gaps, skips, reordering.

        Hostile imports return problems instead of raising. Integrity of
        a prefix verifies; ``require_complete=True`` also demands every
        planned step, which catches tail truncation.
        """
        if records is None:
            with self._lock:
                records = [dict(r) for r in self._records]
        if not isinstance(records, (list, tuple)):
            return False, ["records must be a list of record dicts, got "
                           f"{type(records).__name__}"]
        if not isinstance(require_complete, bool):
            return False, ["require_complete must be True or False, got "
                           f"{require_complete!r}"]
        problems = []
        if len(records) > len(self._steps):
            problems.append("more transitions than planned steps")
        if require_complete and len(records) < len(self._steps):
            problems.append(
                f"incomplete: {len(records)} of {len(self._steps)} steps "
                "recorded (truncated log, or plan not finished)")
        prev, last_ts = "0" * 64, self._created_at
        for i, rec in enumerate(records[:len(self._steps)]):
            if not isinstance(rec, dict):
                problems.append(f"record {i}: not a dict")
                prev = None
                continue
            if set(rec) != _FIELDS:
                problems.append(
                    f"record {i}: fields {sorted(rec)} != expected "
                    f"{sorted(_FIELDS)} (missing or extra fields)")
            seq = rec.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq != i:
                problems.append(
                    f"record {i}: sequence gap or reorder (seq={seq!r})")
            if rec.get("step") != self._steps[i]:
                problems.append(
                    f"record {i}: step {rec.get('step')!r} != expected "
                    f"{self._steps[i]!r} (skipped/reordered step)")
            actor = rec.get("actor")
            if not isinstance(actor, str) or not _visible(actor) \
                    or len(actor) > 256:
                problems.append(f"record {i}: actor missing, blank-"
                                "looking or overlong")
            ts = rec.get("ts")
            if not _finite_number(ts):
                problems.append(f"record {i}: ts is not a finite number")
            elif ts < last_ts:
                problems.append(
                    f"record {i}: ts goes backwards ({ts!r} < {last_ts!r})")
            else:
                last_ts = ts
            if prev is not None and rec.get("prev") != prev:
                problems.append(f"record {i}: broken hash chain link")
            body = {k: v for k, v in rec.items() if k != "hash"}
            try:
                digest = _hash(body)
            except (TypeError, ValueError):
                digest = None
            if not isinstance(rec.get("hash"), str) \
                    or not _HASH.fullmatch(rec["hash"]) \
                    or digest != rec["hash"]:
                problems.append(
                    f"record {i}: hash mismatch (record was edited)")
            prev = rec.get("hash") if isinstance(rec.get("hash"), str) else None
        return (not problems), problems

    def starvation_alert(self, now):
        """Quiet-mode detector: alert if no progress within the window."""
        with self._lock:
            if len(self._records) == len(self._steps):
                return None
            last = self._records[-1]["ts"] if self._records \
                else self._created_at
            next_step = self._steps[len(self._records)]
        if not _finite_number(now):
            return (f"clock reading {now!r} is not a finite number; "
                    "cannot tell whether the plan has stalled -- check "
                    "the clock")
        if now < last:
            return (f"clock moved backwards: now {now:.0f}s is before "
                    f"last progress at {last:.0f}s; check the clock")
        idle = now - last
        if idle > self._quiet_window:
            return (f"no progress for {idle:.0f}s "
                    f"(window {self._quiet_window}s); "
                    f"stuck before step {next_step!r}")
        return None
