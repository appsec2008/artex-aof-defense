"""Egress noise governor: rate, concurrency, backoff and cache hygiene.

Chapter: 17 (egress governor). Pattern: an agent's outbound requests pass
a per-target token bucket and concurrency cap, honour server backoff,
and cache only responses that pass the cache rule below.
Threat: an agent loop hammers a target (self-inflicted denial of service,
account lockout, IP ban), ignores Retry-After, or caches an error page
carrying a Set-Cookie so a later user/session is served the poisoned
entry (cache poisoning).
Defence: a token bucket per target (burst + steady rate), a per-target
in-flight cap, a cooldown after 429/503 that honours Retry-After in both
seconds and HTTP-date form, and a cache rule that refuses to mark 403/404
responses carrying Set-Cookie as cacheable (nor no-store/private/
no-cache responses, Vary: * responses, nor statuses outside a small
cacheable allow-list). Targets are normalized to a bare lowercase
host -- numeric IP spellings (0177.0.0.1, 2130706433, 127.1) collapse
to the canonical address -- so APP.example.com, app.example.com. and
https://app.example.com:443/x share one bucket instead of three.
Configuration is validated (a zero/NaN rate fails at setup, not as a
division by zero mid-run), a clock stepping backwards cannot drain a
bucket, a 429/503 with a missing or unreadable Retry-After still cools
down for a default interval, an absurd Retry-After is capped, and the
number of distinct targets tracked is bounded so hostname rotation
cannot grow state without limit. State changes are lock-guarded, so
concurrent acquirers cannot overshoot the caps. The clock is injected,
so tests are deterministic and no network is touched.
Limits: in-process state only; a fleet of agents needs a shared limiter.
The governor throttles volume, not content -- pair it with scope (Ch. 4)
and replay (Ch. 14) checks. A plain 200 response carrying Set-Cookie may
be marked cacheable by should_cache (the demo's documented behaviour);
a shared cache must still strip Set-Cookie before storing, or serve
that entry only to the session it was set for. should_cache sees only
the response: it cannot know the request carried Authorization, so a
shared cache must apply its own rule there. acquire()/release() are a
pair with no handle, so a double release can free another caller's
slot; prefer slot(), and treat release() returning False as a bug in
the caller.
"""
import math
import re
import os
import sys
import threading
import time
from contextlib import contextmanager
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

CACHEABLE_STATUSES = {200, 203, 204, 206, 301, 308, 410}


def _numeric_ipv4(host):
    """Canonical dotted quad for inet_aton spellings, else None.

    0177.0.0.1, 0x7f000001, 127.1 and 2130706433 are one target for
    rate-limit purposes, however the caller spells them (see Ch. 14).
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
        else:
            return None
    if any(value > 255 for value in values[:-1]):
        return None
    if values[-1] >= 256 ** (5 - len(values)):
        return None
    address = values[-1]
    for i, value in enumerate(values[:-1]):
        address += value << (8 * (3 - i))
    return ".".join(str((address >> shift) & 0xFF)
                    for shift in (24, 16, 8, 0))


def parse_retry_after(value, now):
    """Seconds to wait from a Retry-After header value, or None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) and value >= 0 else None
    value = str(value).strip()
    try:
        seconds = float(value)
    except ValueError:
        seconds = None
    if seconds is not None:
        return seconds if math.isfinite(seconds) and seconds >= 0 else None
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)  # HTTP dates are GMT
    return max(0.0, when.timestamp() - now)


def _header_map(headers):
    """{lowercase name: joined value} from a dict or pairs, else None."""
    if headers is None:
        return {}
    if isinstance(headers, dict):
        items = list(headers.items())
    else:
        try:
            items = [tuple(pair) for pair in headers]
        except TypeError:
            return None
        if any(len(pair) != 2 for pair in items):
            return None
    result = {}
    for name, value in items:
        if not isinstance(name, str):
            return None
        if isinstance(value, (list, tuple)):
            if not all(isinstance(v, str) for v in value):
                return None
            value = ", ".join(value)
        elif not isinstance(value, str):
            return None
        key = name.strip().lower()
        result[key] = f"{result[key]}, {value}" if key in result else value
    return result


def should_cache(status, headers=None):
    """(cacheable, reason) for one response."""
    if isinstance(status, str) and status.strip().isdigit():
        status = int(status.strip())
    if not isinstance(status, int) or isinstance(status, bool):
        return False, f"status {status!r} is not an HTTP status code"
    headers = _header_map(headers)
    if headers is None:
        return False, "headers are malformed; refusing to cache"
    if status in (403, 404) and "set-cookie" in headers:
        return False, "error response with Set-Cookie; caching it would " \
                      "poison the cache for other sessions"
    if "set-cookie" in headers and status != 200:
        return False, f"status {status} with Set-Cookie; caching it " \
                      "would serve one session's cookie to others"
    directives = {directive.strip().split("=", 1)[0].strip()
                  for directive in
                  headers.get("cache-control", "").lower().split(",")}
    if directives & {"no-store", "private"}:
        return False, "Cache-Control forbids shared caching"
    if "no-cache" in directives:
        return False, ("Cache-Control: no-cache requires revalidation "
                       "before reuse, and this rule has no revalidator; "
                       "refusing to mark it cacheable")
    vary = {part.strip() for part in
            headers.get("vary", "").split(",")}
    if "*" in vary:
        return False, "Vary: * responses must not be reused"
    if status not in CACHEABLE_STATUSES:
        return False, f"status {status} is not in the cacheable allow-list"
    return True, "cacheable response"


def _target_key(target):
    """Bare lowercase host for a target spelled as host, host:port or URL."""
    if not isinstance(target, str):
        return ""
    text = target.strip()
    if "://" in text:
        text = urlparse(text).hostname or ""
    else:
        text = text.split("/", 1)[0].rsplit("@", 1)[-1]
        if text.startswith("[") and "]" in text:
            text = text[1:text.index("]")]
        elif text.count(":") == 1:
            text = text.split(":", 1)[0]
    text = text.lower().rstrip(".")
    numeric = _numeric_ipv4(text)
    if numeric:
        return numeric
    if ":" not in text and text:
        try:
            text = text.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
    return text


class _Bucket:
    def __init__(self, rate, burst, now):
        self.rate, self.burst = rate, burst
        self.tokens, self.updated = float(burst), now

    def take(self, now):
        elapsed = max(0.0, now - self.updated)  # clock steps back: no drain
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        self.updated = max(self.updated, now)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True, 0.0
        return False, (1.0 - self.tokens) / self.rate


class EgressGovernor:
    def __init__(self, rate_per_sec=2.0, burst=5, max_concurrency=4,
                 clock=time.monotonic, wall_clock=time.time, audit=None,
                 max_targets=10000, default_cooldown=1.0,
                 max_cooldown=3600.0):
        for name, value in (("rate_per_sec", rate_per_sec),
                            ("burst", burst),
                            ("default_cooldown", default_cooldown),
                            ("max_cooldown", max_cooldown)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number, "
                                 f"got {value!r}")
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be positive; a zero rate "
                             "would block every request forever")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        if default_cooldown < 0 or max_cooldown <= 0:
            raise ValueError("cooldown bounds must be non-negative / "
                             "positive")
        for name, value in (("max_concurrency", max_concurrency),
                            ("max_targets", max_targets)):
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 1:
                raise ValueError(f"{name} must be a positive integer, "
                                 f"got {value!r}")
        self.rate, self.burst = float(rate_per_sec), float(burst)
        self.max_concurrency = max_concurrency
        self.max_targets = max_targets
        self.default_cooldown = float(default_cooldown)
        self.max_cooldown = float(max_cooldown)
        self.clock = clock            # monotonic, for buckets/cooldowns
        self.wall_clock = wall_clock  # epoch, for Retry-After HTTP-dates
        self.audit = audit
        self._buckets, self._in_flight, self._cooldown_until = {}, {}, {}
        self._overflow_cooldown_until = 0.0
        self._lock = threading.RLock()

    def acquire(self, target):
        """Ask permission for one request. Returns (ok, reason, wait_secs).

        On success the caller must call release(target) when done (or use
        the slot() context manager, which cannot forget).
        """
        key = _target_key(target)
        with self._lock:
            if not key:
                return self._decide(repr(target), False,
                                    "target host is required", 0.0)
            try:
                now = self.clock()
            except Exception:
                now = None
            if isinstance(now, bool) \
                    or not isinstance(now, (int, float)) \
                    or not math.isfinite(now):
                return self._decide(
                    key, False,
                    "clock returned an unusable time; fix the injected "
                    "clock -- refusing rather than guessing", 0.0)
            cooldown = max(self._cooldown_until.get(key, 0.0),
                           self._overflow_cooldown_until
                           if key not in self._cooldown_until else 0.0)
            if now < cooldown:
                return self._decide(key, False,
                                    "honouring Retry-After cooldown",
                                    cooldown - now)
            if cooldown and key in self._cooldown_until:
                del self._cooldown_until[key]
            if self._in_flight.get(key, 0) >= self.max_concurrency:
                return self._decide(
                    key, False,
                    "concurrency cap reached; release a slot or retry "
                    "later", 0.0)
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_targets:
                    # Evict an idle, refilled bucket before refusing:
                    # the bound is on state, not a permanent lockout
                    # for every target seen after the first N.
                    for old_key, old in list(self._buckets.items()):
                        idle = self._in_flight.get(old_key, 0) == 0 \
                            and old_key not in self._cooldown_until
                        refilled = min(
                            old.burst,
                            old.tokens + max(0.0, now - old.updated)
                            * old.rate) >= old.burst
                        if idle and refilled:
                            del self._buckets[old_key]
                            break
                if len(self._buckets) >= self.max_targets:
                    return self._decide(
                        key, False,
                        f"too many distinct targets tracked "
                        f"(limit {self.max_targets}); refusing a new "
                        "target rather than growing state without bound",
                        0.0)
                bucket = self._buckets[key] = _Bucket(
                    self.rate, self.burst, now)
            ok, wait = bucket.take(now)
            if not ok:
                return self._decide(key, False, "rate limit", wait)
            self._in_flight[key] = self._in_flight.get(key, 0) + 1
            return self._decide(key, True,
                                "within rate and concurrency", 0.0)

    def _decide(self, target, ok, reason, wait):
        if self.audit is not None and not ok:
            self.audit.append("egress-governor", "egress_blocked",
                              {"target": target, "reason": reason,
                               "wait_seconds": round(wait, 3)})
        return ok, reason, wait

    def release(self, target):
        """Free one slot. Returns False if none was held (caller bug:
        a double release must not silently free another caller's slot
        next time)."""
        key = _target_key(target)
        with self._lock:
            if self._in_flight.get(key, 0) > 0:
                self._in_flight[key] -= 1
                return True
            return False

    @contextmanager
    def slot(self, target):
        ok, reason, wait = self.acquire(target)
        if not ok:
            raise RuntimeError(f"egress blocked for {target}: {reason} "
                               f"(retry in {wait:.2f}s)")
        try:
            yield
        finally:
            self.release(target)

    def note_response(self, target, status, headers=None):
        """Feed a response back: 429/503 starts a cooldown; returns wait.

        An explicit Retry-After of 0 means no wait. A missing or
        unreadable Retry-After still cools down for default_cooldown --
        the server said "slow down" even if it did not say for how long.
        The wait is capped at max_cooldown, and a later, shorter
        Retry-After never shortens a cooldown already in force.
        """
        if isinstance(status, str) and status.strip().isdigit():
            status = int(status.strip())
        if status not in (429, 503):
            return 0.0
        key = _target_key(target)
        if not key:
            return 0.0
        header_map = _header_map(headers) or {}
        wait = parse_retry_after(header_map.get("retry-after"),
                                 self.wall_clock())
        if wait is None:
            wait = self.default_cooldown
        wait = min(wait, self.max_cooldown)
        if wait <= 0:
            return 0.0
        with self._lock:
            try:
                now = self.clock()
            except Exception:
                now = None
            if isinstance(now, bool) \
                    or not isinstance(now, (int, float)) \
                    or not math.isfinite(now):
                return wait
            until = now + wait
            if key in self._cooldown_until \
                    or len(self._cooldown_until) < self.max_targets:
                if until > self._cooldown_until.get(key, 0.0):
                    self._cooldown_until[key] = until
            elif until > self._overflow_cooldown_until:
                # State is full: never evict another target's cooldown
                # (hostname rotation would clear a victim's backoff).
                # One shared overflow cooldown fails closed for targets
                # with no entry of their own instead.
                self._overflow_cooldown_until = until
        return wait
