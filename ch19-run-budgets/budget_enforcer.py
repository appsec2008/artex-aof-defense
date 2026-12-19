"""Run-budget enforcer with admission, reservation and forced wrap-up.

Chapter: 19 (run budgets).
Pattern: two-phase budget accounting -- admission reserves an estimate
before work starts, settlement charges the actual cost afterwards, and a
wrap-up reserve is fenced off so conclusions can always be written out.
Threat: a runaway agent burns tokens, time and requests without limit; or
the budget ledger fails to load and the run proceeds unmetered (the book's
finding: ARTEX ``seedBudget`` fails open when restored spend cannot be
read, so a revived run can spend past its cap).
Defence: token, wall-clock and request budgets checked together; every
dispatch first reserves its estimate against what remains after the
wrap-up reserve; if the budget store is unavailable at load or at any
later write, admission is denied (fail closed) rather than assumed zero;
when the budget is exhausted the enforcer forces wrap-up and returns the
conclusions recorded so far instead of discarding them. Amounts must be
non-negative whole numbers -- a negative or NaN settlement is denied and
the reservation kept, so settlement can never mint budget -- and a
restored ledger that is corrupt (missing, negative or non-integer
fields) fails closed exactly like an unreadable one. Admission,
settlement and release are lock-guarded, so concurrent workers cannot
over-reserve against the same remaining budget.
Reservations are persisted with the spent totals and reloaded before
each admission/settlement, so two enforcers sharing one store cannot
reserve the same budget twice and a restart does not lose live holds.
Limits: estimates are only as honest as the caller; a worker that lies
about its estimate is caught at settlement, not before. The in-memory
store here is a teaching stand-in for a transactional ledger; a real
ledger needs atomic reserve/settle across processes (the reload here
serializes through the store's lock when it has one). If the store
dies at settlement the charge stands in memory and admission stays
closed, but a restarted process can only see what the store last
persisted.
"""
import copy
import math
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field

MAX_LIVE_RESERVATIONS = 10_000
MAX_CONCLUSIONS = 1_000
MAX_CONCLUSION_CHARS = 10_000


class BudgetStoreUnavailable(Exception):
    """Raised by a budget store that cannot read or persist the ledger."""


class InMemoryBudgetStore:
    """Ledger store interface: ``load() -> dict | None``, ``save(dict)``."""

    def __init__(self, initial=None):
        self._state = copy.deepcopy(initial)
        # Enforcers sharing this store serialize reload+decide+persist
        # through this lock, so they cannot double-reserve.
        self.lock = threading.RLock()

    def load(self):
        return copy.deepcopy(self._state) if self._state else None

    def save(self, state):
        self._state = copy.deepcopy(state)


class FailingBudgetStore:
    """Store that is down: every access raises. Used to prove fail-closed."""

    def load(self):
        raise BudgetStoreUnavailable("budget store unavailable")

    def save(self, state):
        raise BudgetStoreUnavailable("budget store unavailable")


@dataclass
class Decision:
    allowed: bool
    reason: str
    reservation_id: str = None


@dataclass
class _Reservation:
    tokens: int
    requests: int


def _is_amount(value):
    return isinstance(value, int) and not isinstance(value, bool) \
        and value >= 0


@dataclass
class BudgetEnforcer:
    token_limit: int
    time_limit_s: float
    request_limit: int
    wrapup_reserve_tokens: int = 0
    store: object = field(default_factory=InMemoryBudgetStore)
    audit: object = None
    clock: object = time.monotonic

    def __post_init__(self):
        for name in ("token_limit", "request_limit",
                     "wrapup_reserve_tokens"):
            if not _is_amount(getattr(self, name)):
                raise ValueError(
                    f"{name} must be a non-negative whole number, got "
                    f"{getattr(self, name)!r}")
        if self.wrapup_reserve_tokens > self.token_limit:
            raise ValueError(
                "wrapup_reserve_tokens cannot exceed token_limit "
                f"({self.wrapup_reserve_tokens} > {self.token_limit}); "
                "ordinary work would have no budget at all")
        if isinstance(self.time_limit_s, bool) \
                or not isinstance(self.time_limit_s, (int, float)) \
                or not math.isfinite(self.time_limit_s) \
                or self.time_limit_s < 0:
            raise ValueError(
                "time_limit_s must be a finite, non-negative number of "
                f"seconds, got {self.time_limit_s!r}")
        self._lock = threading.RLock()
        try:
            self._started = self.clock()
        except Exception as exc:
            raise ValueError(
                f"clock must return epoch/monotonic seconds: {exc}"
            ) from None
        if isinstance(self._started, bool) \
                or not isinstance(self._started, (int, float)) \
                or not math.isfinite(self._started):
            raise ValueError(
                "clock must return a finite number of seconds, got "
                f"{self._started!r}; a NaN clock would never exhaust "
                "the time budget")
        self._spent_tokens = 0
        self._spent_requests = 0
        self._reservations = {}
        self._conclusions = []
        self._wrapped_up = False
        self._store_down = False
        try:
            restored = self.store.load()
        except Exception:   # any store failure, not just the typed one
            # Fail closed: unknown restored spend is treated as "no
            # admission", never as zero spend (the seedBudget finding).
            self._store_down = True
            self._log("budget_store_unavailable", {"phase": "load"})
            return
        if restored is not None and not self._apply_state(restored):
            # A corrupt or partial ledger is unknown spend too.
            self._store_down = True
            self._log("budget_store_unavailable",
                      {"phase": "load", "why": "corrupt ledger"})

    # -- accounting views -------------------------------------------------
    @property
    def reserved_tokens(self):
        with self._lock:
            return sum(r.tokens for r in self._reservations.values())

    @property
    def reserved_requests(self):
        with self._lock:
            return sum(r.requests for r in self._reservations.values())

    def remaining(self):
        """(tokens, seconds, requests) left, net of live reservations."""
        with self._lock:
            try:
                now = self.clock()
            except Exception:
                now = None
            if isinstance(now, bool) \
                    or not isinstance(now, (int, float)) \
                    or not math.isfinite(now):
                seconds = float("-inf")   # broken clock: no time left
            else:
                seconds = self.time_limit_s - max(0.0, now - self._started)
            return (
                self.token_limit - self._spent_tokens
                - sum(r.tokens for r in self._reservations.values()),
                seconds,
                self.request_limit - self._spent_requests
                - sum(r.requests for r in self._reservations.values()),
            )

    def exhausted(self):
        tokens, seconds, requests = self.remaining()
        return (self._store_down or self._wrapped_up or seconds <= 0
                or requests <= 0 or tokens <= self.wrapup_reserve_tokens)

    # -- admission vs reservation -----------------------------------------
    def admit(self, est_tokens, est_requests=1):
        """Reserve an estimate, or deny. Admission never spends; it holds.

        The wrap-up reserve is fenced: ordinary work may not reserve into
        it, so forced wrap-up always has tokens left to report with.
        """
        with self._locked():
            if self._store_down or not self._sync():
                return self._deny(
                    "budget store unavailable; failing closed")
            if self._wrapped_up:
                return self._deny("run already wrapped up")
            if not _is_amount(est_tokens) or not _is_amount(est_requests):
                return self._deny(
                    "estimate must be a non-negative whole number of "
                    f"tokens/requests, got {est_tokens!r}/"
                    f"{est_requests!r}")
            if len(self._reservations) >= MAX_LIVE_RESERVATIONS:
                return self._deny("too many live reservations; settle or "
                                  "release some first")
            tokens, seconds, requests = self.remaining()
            if seconds <= 0:
                return self._deny("time budget exhausted; wrap up")
            if requests <= 0 or est_requests > requests:
                return self._deny("request budget exhausted; wrap up")
            if tokens - self.wrapup_reserve_tokens <= 0 \
                    or est_tokens > tokens - self.wrapup_reserve_tokens:
                return self._deny(
                    "token budget would breach wrap-up reserve; wrap up")
            rid = uuid.uuid4().hex
            self._reservations[rid] = _Reservation(est_tokens, est_requests)
            if not self._persist():
                del self._reservations[rid]
                return self._deny(
                    "budget store unavailable; failing closed")
            try:
                self._log("budget_reserved",
                          {"reservation": rid, "tokens": est_tokens,
                           "requests": est_requests})
            except Exception:
                # No unaudited admission, and no leaked hold.
                del self._reservations[rid]
                self._persist()
                return Decision(
                    False, "audit unavailable; admission withheld "
                    "rather than granted unaudited")
            return Decision(True, "reserved", rid)

    def settle(self, reservation_id, actual_tokens, actual_requests=1):
        """Charge actual cost and release the hold. Returns Decision.

        Overspend is charged in full (the ledger must tell the truth);
        it simply leaves nothing for further admission. A negative or
        non-integer actual is denied and the reservation is kept, so a
        bogus settlement can neither mint budget nor destroy the hold.
        Settling after wrap-up is allowed: in-flight work still counts.
        """
        with self._locked():
            self._sync()
            if not _is_amount(actual_tokens) \
                    or not _is_amount(actual_requests):
                return self._deny(
                    "actual cost must be a non-negative whole number "
                    f"of tokens/requests, got {actual_tokens!r}/"
                    f"{actual_requests!r}; reservation kept")
            hold = self._reservations.get(reservation_id) \
                if isinstance(reservation_id, str) else None
            if hold is None:
                return self._deny("unknown reservation")
            # Audit first: if the write fails the hold and the ledger
            # are untouched, so the caller can retry the settlement
            # instead of being charged behind an exception.
            self._log("budget_settled",
                      {"reservation": reservation_id,
                       "tokens": actual_tokens,
                       "requests": actual_requests,
                       "spent_tokens": self._spent_tokens + actual_tokens})
            del self._reservations[reservation_id]
            self._spent_tokens += actual_tokens
            self._spent_requests += actual_requests
            if not self._persist():
                return self._deny(
                    "charged in memory, but budget store unavailable; "
                    "failing closed")
            return Decision(True, "settled")

    def release(self, reservation_id):
        """Cancel a reservation without charge (work never ran)."""
        with self._locked():
            self._sync()
            if not isinstance(reservation_id, str) \
                    or reservation_id not in self._reservations:
                return False
            self._log("budget_released",
                      {"reservation": reservation_id})
            del self._reservations[reservation_id]
            return self._persist()

    # -- conclusions and forced wrap-up ------------------------------------
    def record_conclusion(self, text):
        if not isinstance(text, str) or not text.strip() \
                or len(text) > MAX_CONCLUSION_CHARS:
            raise ValueError(
                "conclusion must be non-empty text of at most "
                f"{MAX_CONCLUSION_CHARS} characters")
        with self._lock:
            if len(self._conclusions) >= MAX_CONCLUSIONS:
                raise ValueError(
                    f"at most {MAX_CONCLUSIONS} conclusions; wrap up "
                    "and start a new run instead of growing without "
                    "bound")
            self._conclusions.append(text)

    def wrap_up(self):
        """Force wrap-up: stop admission, preserve conclusions verbatim."""
        with self._locked():
            self._sync()
            self._wrapped_up = True
            tokens, seconds, requests = self.remaining()
            report = {
                "status": "wrapped_up",
                "reason": ("budget store unavailable" if self._store_down
                           else "budget exhausted or operator wrap-up"),
                "conclusions": list(self._conclusions),
                "spent_tokens": self._spent_tokens,
                "spent_requests": self._spent_requests,
                "remaining_tokens": tokens,
                "remaining_requests": requests,
            }
            try:
                self._log("budget_wrap_up",
                          {"conclusions": len(self._conclusions),
                           "spent_tokens": self._spent_tokens})
            except Exception:
                # Conclusions are the point of wrap-up; an audit
                # outage must not discard them.
                report["audit_error"] = "wrap-up could not be audited"
            return report

    # -- internals ----------------------------------------------------------
    @contextmanager
    def _locked(self):
        with self._lock:
            store_lock = getattr(self.store, "lock", None)
            if store_lock is None:
                yield
            else:
                with store_lock:
                    yield

    def _apply_state(self, state):
        """Adopt a persisted ledger; False if it is corrupt."""
        if not isinstance(state, dict) \
                or not _is_amount(state.get("tokens")) \
                or not _is_amount(state.get("requests")):
            return False
        raw = state.get("reservations", {})
        if not isinstance(raw, dict) \
                or len(raw) > MAX_LIVE_RESERVATIONS:
            return False
        reservations = {}
        for rid, hold in raw.items():
            if not isinstance(rid, str) or not isinstance(hold, dict) \
                    or not _is_amount(hold.get("tokens")) \
                    or not _is_amount(hold.get("requests")):
                return False
            reservations[rid] = _Reservation(hold["tokens"],
                                             hold["requests"])
        self._spent_tokens = state["tokens"]
        self._spent_requests = state["requests"]
        self._reservations = reservations
        return True

    def _sync(self):
        """Reload the ledger so a shared store is one budget, not two.

        Another enforcer (or a previous process) may have reserved or
        settled since this instance last looked.  A store that cannot
        be read, or whose ledger vanished/corrupted, fails closed.
        """
        if self._store_down:
            return False
        try:
            restored = self.store.load()
        except Exception:
            self._store_down = True
            return False
        if restored is None:
            if self._spent_tokens or self._spent_requests \
                    or self._reservations:
                self._store_down = True   # ledger vanished: unknown
                return False
            return True
        if not self._apply_state(restored):
            self._store_down = True
            return False
        return True

    def _persist(self):
        try:
            self.store.save({
                "tokens": self._spent_tokens,
                "requests": self._spent_requests,
                "reservations": {
                    rid: {"tokens": hold.tokens,
                          "requests": hold.requests}
                    for rid, hold in self._reservations.items()}})
            return True
        except Exception:   # any store failure fails closed
            self._store_down = True
            try:
                self._log("budget_store_unavailable", {"phase": "save"})
            except Exception:
                pass        # the denial stands even if audit is down too
            return False

    def _deny(self, reason):
        try:
            self._log("budget_denied", {"reason": reason})
        except Exception:
            # A denial must reach the caller as a denial, never as an
            # exception a sloppy caller might treat as "no decision".
            reason += "; audit unavailable (denial stands)"
        return Decision(False, reason)

    def _log(self, action, detail):
        if self.audit is not None:
            self.audit.append("budget-enforcer", action, detail)
