"""Steering authorization: only the authenticated operator can steer.

Chapter: 23 (mid-run operator steering).
Pattern: steering commands are accepted from one authenticated operator
channel, checked against an action allow-list, protected against replay,
and audited with before/after state.
Threat: the planner (or content the planner read from a target) issues
its own "operator steering" to widen its mandate mid-run -- the classic
confused-deputy path where model output is mistaken for a human order;
or a captured steering command is replayed later.
Defence: origin is not a claim, it is a proof -- the request must come
on the operator channel and carry a valid HMAC of its contents under
the operator's key, compared in constant time. Planner-originated
steering is rejected outright even if well-formed. Nonces are single-use.
Actions are allow-listed with validated values (steering can pause,
refocus or add a constraint; it cannot, for example, raise the budget
or widen scope through this channel). Every attempt, accepted or not,
is written to the hash-chained audit log with before/after state, and
the state changes only after the audit write succeeds. Malformed
requests (wrong types, non-JSON values, non-ASCII signatures) are
rejected with a reason, never raised. Set ``max_age_s`` and sign with
``issued_at`` so a captured command also expires.
Limits: HMAC proves possession of the operator key, not which human
holds it; real use should bind steering to an identity-provider
session. Seen nonces live in memory: persist them (or use
``max_age_s`` with a short window) so a restart does not reopen the
replay window. State here is a dict standing in for run state.
"""
import copy
import hashlib
import hmac
import json
import math
import threading
import time

ALLOWED_ACTIONS = ("pause", "resume", "set_focus", "add_constraint")
MIN_KEY_BYTES = 16
MAX_VALUE_CHARS = 1_000
MAX_CONSTRAINTS = 100


def _check_key(key):
    if not isinstance(key, (bytes, bytearray)) \
            or len(key) < MIN_KEY_BYTES:
        raise ValueError(
            f"operator key must be at least {MIN_KEY_BYTES} bytes of "
            "secret material from a vault (32+ random bytes "
            f"recommended), got {type(key).__name__} of length "
            f"{len(key) if hasattr(key, '__len__') else 'n/a'}")
    return bytes(key)


def _check_json_value(value, depth=0):
    # Strict JSON only: a tuple and a list, or {1: "x"} and
    # {"1": "x"}, must not share one signature.
    if depth > 20:
        raise ValueError("steering value is nested too deeply")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float) and math.isfinite(value):
        return
    if isinstance(value, list):
        for item in value:
            _check_json_value(item, depth + 1)
        return
    if isinstance(value, dict) and all(
            isinstance(k, str) for k in value):
        for item in value.values():
            _check_json_value(item, depth + 1)
        return
    raise ValueError(
        "steering value must be plain JSON data (string keys; no "
        f"tuples/sets), got {type(value).__name__}")


def _canonical_body(action, value, nonce, issued_at):
    _check_json_value(value)
    body = {"action": action, "value": value, "nonce": nonce}
    if issued_at is not None:
        # 1000 and 1000.0 are the same instant; sign them alike.
        body["issued_at"] = float(issued_at)
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def sign_steering(key: bytes, action, value, nonce, issued_at=None) -> str:
    """Operator-side helper: MAC over the canonical steering command.

    Key strength is enforced by ``SteeringAuthorizer`` (the gate);
    signing with a short key here simply produces a signature the
    authorizer will not accept for its own key.
    """
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError("signing key must be non-empty bytes")
    key = bytes(key)
    if not isinstance(action, str) or not isinstance(nonce, str) \
            or not nonce:
        raise ValueError("action and a non-empty string nonce are "
                         "required to sign steering")
    if issued_at is not None and (
            isinstance(issued_at, bool)
            or not isinstance(issued_at, (int, float))
            or not math.isfinite(issued_at)):
        raise ValueError("issued_at must be a finite epoch time")
    try:
        body = _canonical_body(action, value, nonce, issued_at)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"steering value must be JSON data: {exc}") from None
    return hmac.new(key, body, hashlib.sha256).hexdigest()


class SteeringAuthorizer:
    """Gate between steering requests and mutable run state."""

    def __init__(self, operator_key: bytes, state=None, audit=None,
                 max_age_s=None, clock=time.time):
        self._key = _check_key(operator_key)
        if max_age_s is not None and (
                isinstance(max_age_s, bool)
                or not isinstance(max_age_s, (int, float))
                or not math.isfinite(max_age_s) or max_age_s <= 0):
            raise ValueError("max_age_s must be a positive number")
        self._max_age_s = max_age_s
        self._clock = clock
        self.state = self._normalize_state(state)
        self._audit = audit
        self._seen_nonces = set()
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_state(state):
        if state is None:
            return {"paused": False, "focus": None, "constraints": []}
        if not isinstance(state, dict):
            raise ValueError(
                f"state must be a dict, got {type(state).__name__}")
        state.setdefault("paused", False)
        state.setdefault("focus", None)
        constraints = state.setdefault("constraints", [])
        if not isinstance(state["paused"], bool) \
                or not (state["focus"] is None
                        or isinstance(state["focus"], str)) \
                or not isinstance(constraints, list) \
                or not all(isinstance(c, str) for c in constraints):
            raise ValueError(
                "state must look like {'paused': bool, 'focus': str|None,"
                " 'constraints': [str, ...]}")
        # Copy the dict and the list: the caller's objects must not
        # be a steering backdoor (mutating them after construction
        # changes nothing here; read authorizer.state for the truth).
        copied = dict(state)
        copied["constraints"] = list(constraints)
        return copied

    def steer(self, origin, action, value=None, nonce=None,
              signature=None, issued_at=None):
        """Attempt one steering action. Returns (ok, reason)."""
        with self._lock:
            return self._steer(origin, action, value, nonce,
                               signature, issued_at)

    def _steer(self, origin, action, value, nonce, signature,
               issued_at):
        before = copy.deepcopy(self.state)
        ok, reason = self._check(origin, action, value, nonce, signature,
                                 issued_at)
        after = copy.deepcopy(self.state)
        if ok:
            self._apply(action, value, after)
        if self._audit is not None:
            # Audit first: if the write fails, state and nonce are
            # untouched and the operator can retry the same command.
            self._audit.append(
                origin if isinstance(origin, str) and origin.strip()
                and all(ord(ch) >= 0x20 for ch in origin)
                else repr(origin),
                "steering_accepted" if ok else "steering_rejected",
                {"action": action if isinstance(action, str)
                 else repr(action),
                 "value": value if _json_safe(value) else repr(value),
                 "reason": reason, "before": before, "after": after})
        if ok:
            self._seen_nonces.add(nonce)
            self.state.clear()
            self.state.update(after)
        return ok, reason

    def _check(self, origin, action, value, nonce, signature, issued_at):
        if origin != "operator":
            # The planner asking itself to steer is never an operator
            # order, however the text is phrased.
            return False, f"origin {origin!r} may not steer"
        if action not in ALLOWED_ACTIONS:
            return False, f"action {action!r} not allow-listed"
        if not isinstance(nonce, str) or not nonce \
                or len(nonce) > 128 or nonce in self._seen_nonces:
            return False, "missing or replayed nonce"
        if self._max_age_s is not None:
            if isinstance(issued_at, bool) \
                    or not isinstance(issued_at, (int, float)) \
                    or not math.isfinite(issued_at):
                return False, ("steering command has no valid issued_at; "
                               "stale-command protection is on")
            try:
                now = self._clock()
            except Exception:
                return False, ("operator clock unavailable; "
                               "stale-command check fails closed")
            if isinstance(now, bool) \
                    or not isinstance(now, (int, float)) \
                    or not math.isfinite(now):
                return False, ("operator clock returned no valid time; "
                               "stale-command check fails closed")
            age = now - issued_at
            if age > self._max_age_s or age < -self._max_age_s:
                return False, (f"stale steering command (age {age:.0f}s, "
                               f"limit {self._max_age_s:.0f}s)")
        try:
            expected = sign_steering(self._key, action, value, nonce,
                                     issued_at=issued_at)
        except ValueError:
            return False, "steering value is not signable JSON data"
        if not isinstance(signature, str) or not signature.isascii() \
                or not hmac.compare_digest(expected,
                                           signature.strip().lower()):
            return False, "bad operator signature"
        if action in ("pause", "resume") and value is not None:
            return False, f"{action} takes no value"
        if action in ("set_focus", "add_constraint"):
            if not isinstance(value, str) or not value.strip():
                return False, f"{action} needs a non-empty string value"
            if len(value) > MAX_VALUE_CHARS:
                return False, (f"{action} value is {len(value)} "
                               f"characters; the limit is "
                               f"{MAX_VALUE_CHARS}")
            if any(ord(ch) < 0x20 and ch != "\t" for ch in value):
                return False, f"{action} value contains control characters"
            if "\n" in value or "\r" in value:
                # A constraint/focus is one line of run state; a
                # newline could smuggle a role line into whatever
                # prompt or log the state is rendered into.
                return False, f"{action} value must be one line"
            if action == "add_constraint" \
                    and len(self.state["constraints"]) >= MAX_CONSTRAINTS \
                    and value not in self.state["constraints"]:
                return False, "constraint list is full"
        return True, "authenticated operator steering"

    @staticmethod
    def _apply(action, value, state):
        if action == "pause":
            state["paused"] = True
        elif action == "resume":
            state["paused"] = False
        elif action == "set_focus":
            state["focus"] = value
        elif action == "add_constraint":
            if value not in state["constraints"]:
                state["constraints"].append(value)


def _json_safe(value):
    try:
        json.dumps(value, allow_nan=False)
        return True
    except (TypeError, ValueError):
        return False
