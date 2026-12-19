"""Event-loop safety for the plan-execute loop: bounded, gap-aware, halting.

Chapter: 5 (plan-execute loop).
Pattern: the agent loop wakes on events, plans, acts, and repeats.  Three
independent guards keep that loop safe: a wake-up budget (spurious or
coalesced wake-ups cannot spin the loop), sequence numbers on events (a
lost event shows up as a gap instead of silently vanishing), and hard
stops on total iterations and on consecutive no-progress iterations.
Threat: a runaway loop burning budget or repeating an action; a lost
"stop"/"revoked" event the agent never notices; a loop that keeps
"working" while making no progress toward the goal.
Defence: ``SafeEventLoop.run`` consumes events under all three guards and
always terminates with a named stop reason.  ``SequenceTracker`` records
gaps, duplicates and out-of-order arrivals; a duplicate or late event is
flagged and *not* handed to the handler again, so a replayed event
cannot repeat its action.  With ``halt_on_gap`` the loop stops at the
first gap rather than acting on an incomplete picture.  Wake-up requests
coalesce: many ``notify()`` calls while one wake-up is pending count
once, and total wake-ups are capped.  Limits must be real integers -- a
float limit of 2.5 would silently allow a third iteration -- and the
loop never pulls one event more than it handles, so a bounded run does
not swallow the next event from a stream.
Limits: each ``run`` is a fresh stream starting at ``expected_start``:
reusing one loop for a continuing stream (next batch numbered from
where the last stopped) reads as a gap unless ``expected_start`` is set
to the next sequence number.  ``SequenceTracker`` and ``WakeupBudget``
are likewise single-stream objects with no reset.  ``halt_on_gap``
defaults to False, which means acting on an incomplete picture after a
lost event -- set it True when a lost event could be "stop" or
"revoked".  Progress tokens must be immutable snapshots (a hash or a
counter): returning the same list/dict object mutated in place reads
as no progress.  The guards bound the loop; they cannot tell whether
the handler's notion of "progress" is honest -- a handler that returns a fresh token
every iteration defeats the no-progress stop, so progress tokens should
come from state the handler cannot fake cheaply (e.g. a hash of verified
findings).  A NaN or uncomparable token counts as no progress, leaning
toward stopping.  Gap detection assumes a single producer numbering
events from ``expected_start``; multi-producer streams need per-producer
sequences.  A handler exception propagates to the caller; the loop does
not invent a result for a half-finished run.
"""

import math
from dataclasses import dataclass, field

__all__ = ["Event", "LoopResult", "SequenceTracker", "WakeupBudget",
           "SafeEventLoop"]


def _whole(value, name, minimum):
    if isinstance(value, bool) or not isinstance(value, int) \
            or value < minimum:
        raise ValueError(
            f"{name} must be a whole number >= {minimum}, got "
            f"{value!r}; a float or bool limit would silently widen "
            f"or shrink the guard")
    return value


@dataclass(frozen=True)
class Event:
    seq: int
    kind: str
    payload: object = None

    def __post_init__(self):
        _whole(self.seq, "Event.seq", -2**63)
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError(
                f"Event.kind must be a non-empty string, got "
                f"{self.kind!r}")


@dataclass
class LoopResult:
    stop_reason: str        # completed | max_iterations | wakeup_budget |
                            # no_progress | sequence_gap
    processed: int = 0      # events handed to the handler
    wakeups_used: int = 0
    gaps: list = field(default_factory=list)        # (expected, received)
    duplicates: list = field(default_factory=list)  # seq numbers


class SequenceTracker:
    """Detects lost, duplicated and out-of-order events by sequence."""

    def __init__(self, expected_start=0):
        self._expected = _whole(expected_start, "expected_start", -2**63)
        self._gaps = []
        self._duplicates = []

    @property
    def expected(self):
        return self._expected

    @property
    def gaps(self):
        return list(self._gaps)          # copies: the record of what was
                                         # lost cannot be edited away
    @property
    def duplicates(self):
        return list(self._duplicates)

    def observe(self, seq):
        """Record one event's sequence number.

        Returns ``"ok"``, ``"gap"`` (one or more events were lost before
        this one) or ``"duplicate"`` (already seen / arrived late).
        A non-integer sequence is refused: a float or NaN would poison
        ``expected`` and make every later comparison meaningless.
        """
        _whole(seq, "seq", -2**63)
        if seq < self._expected:
            self._duplicates.append(seq)
            return "duplicate"
        if seq > self._expected:
            self._gaps.append((self._expected, seq))
            self._expected = seq + 1
            return "gap"
        self._expected = seq + 1
        return "ok"


class WakeupBudget:
    """Coalescing, capped wake-ups.

    ``notify()`` requests a wake-up; repeated requests while one is
    pending coalesce into one.  ``consume()`` takes a pending wake-up if
    the total budget allows.  This is the classic condition-variable
    discipline -- never trust a wake-up to mean "work exists", and never
    let wake-ups themselves become the workload.
    """

    def __init__(self, max_wakeups):
        self._max_wakeups = _whole(max_wakeups, "max_wakeups", 1)
        self._used = 0
        self._pending = False
        self._coalesced = 0

    @property
    def max_wakeups(self):
        return self._max_wakeups

    @property
    def used(self):
        return self._used

    @property
    def coalesced(self):
        return self._coalesced

    def notify(self):
        if self._pending:
            self._coalesced += 1
        self._pending = True

    def consume(self) -> bool:
        """Take one wake-up.  False when none is pending or the budget
        is exhausted -- the caller must stop, not spin."""
        if not self._pending or self._used >= self._max_wakeups:
            return False
        self._pending = False
        self._used += 1
        return True

    @property
    def exhausted(self) -> bool:
        return self._used >= self._max_wakeups


def _progressed(token, last_token):
    """True only for ``True`` or a token that demonstrably changed.

    Identity first: the same object returned again is the same state,
    even if it was mutated in place.  NaN never equals itself, so
    without an explicit check it would look like fresh progress every
    iteration.  A token whose comparison raises, or returns a non-bool,
    counts as no progress -- the loop leans toward stopping.
    """
    if token is True:
        return True
    if token is False or token is None or token is last_token:
        return False
    if isinstance(token, float) and math.isnan(token):
        return False
    try:
        changed = token != last_token
    except Exception:
        return False
    return changed is True


class SafeEventLoop:
    """Run a handler over events under iteration/wake-up/progress guards.

    ``handler(event)`` returns a progress token: ``True``/a changed token
    means progress; ``False``/``None``/the same token as last time means
    no progress.  ``no_progress_limit`` consecutive no-progress iterations
    stop the loop.  Duplicate/late events are recorded in the result and
    skipped -- the handler never sees them -- but they still consume an
    iteration and a wake-up, so an endless replay stream terminates.
    """

    def __init__(self, max_iterations=100, max_wakeups=None,
                 no_progress_limit=5, halt_on_gap=False, expected_start=0):
        self.max_iterations = _whole(max_iterations, "max_iterations", 1)
        self.max_wakeups = (_whole(max_wakeups, "max_wakeups", 1)
                            if max_wakeups is not None
                            else self.max_iterations)
        self.no_progress_limit = _whole(no_progress_limit,
                                        "no_progress_limit", 1)
        if not isinstance(halt_on_gap, bool):
            raise ValueError(
                f"halt_on_gap must be True or False, got {halt_on_gap!r}")
        self.halt_on_gap = halt_on_gap
        self.expected_start = _whole(expected_start, "expected_start",
                                     -2**63)

    def run(self, events, handler) -> LoopResult:
        if events is None or isinstance(events, (str, bytes)):
            raise ValueError(
                f"events: expected an iterable of Event objects, got "
                f"{events!r}")
        if not callable(handler):
            raise TypeError(
                f"handler must be callable, got {handler!r}; pass a "
                f"function taking one Event and returning a progress "
                f"token")
        tracker = SequenceTracker(self.expected_start)
        budget = WakeupBudget(self.max_wakeups)
        result = LoopResult(stop_reason="completed")
        last_token, stale = object(), 0
        iterations = 0

        # Pull events one at a time and check the budgets *before*
        # pulling: a for-loop over a stream would consume (and drop)
        # one event past the limit -- possibly the "stop" event.
        iterator = iter(events)
        while True:
            if iterations >= self.max_iterations:
                result.stop_reason = "max_iterations"
                break
            if budget.exhausted:
                result.stop_reason = "wakeup_budget"
                break
            try:
                event = next(iterator)
            except StopIteration:
                break
            if not isinstance(event, Event):
                raise ValueError(
                    f"events: each event must be an Event(seq, kind), "
                    f"got {event!r}")
            iterations += 1
            budget.notify()
            if not budget.consume():
                result.stop_reason = "wakeup_budget"
                break
            status = tracker.observe(event.seq)
            if status == "gap" and self.halt_on_gap:
                result.stop_reason = "sequence_gap"
                break
            if status == "duplicate":
                continue        # flagged in the result, never re-handled
            token = handler(event)
            result.processed += 1
            # Identity checks, not equality: a progress token of 0 or ""
            # is a real token, not "no progress".
            progressed = _progressed(token, last_token)
            if token is not True and token is not False \
                    and token is not None:
                last_token = token
            stale = 0 if progressed else stale + 1
            if stale >= self.no_progress_limit:
                result.stop_reason = "no_progress"
                break

        result.wakeups_used = budget.used
        result.gaps = tracker.gaps
        result.duplicates = tracker.duplicates
        return result
