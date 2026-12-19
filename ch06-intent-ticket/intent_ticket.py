"""Intent tickets: atomic work-ticket claim with lease and fencing token.

Chapter: 6 (intent ticket).
Pattern: a unit of agent work is a ticket.  Exactly one worker may hold
it at a time: claiming is a single atomic compare-and-update in SQLite,
the claim carries a lease (an expiry time), and every claim issues a
monotonically increasing *fencing token*.  Writes (heartbeat, complete,
release) are accepted only from the current owner presenting the current
token before the lease expires.
Threat: two agents doing the same work twice -- or worse, a crashed or
paused ("stale") worker waking up after its ticket was reclaimed and
overwriting the new owner's result.  A lease alone does not stop the
stale writer; it only decides when reclaim is allowed.
Defence: the fencing token.  Reclaiming an expired ticket increments the
token, so every write from the previous holder is rejected by token
mismatch even if it arrives later.  Crash recovery is the same path: a
ticket whose owner died stays claimed only until its lease expires, then
``recover_expired`` (or the next claim) returns it to the pool with the
token bumped, fencing the dead worker should it ever reappear.  Lease
lengths and clocks must be finite numbers: an infinite lease, or a NaN
clock (which SQLite stores as NULL), would claim a ticket forever --
never expiring, never reclaimable, never recoverable.  A heartbeat can
extend a lease but never shorten it.
Limits: one SQLite file is one coordination point -- right for a single
host or a shared filesystem with working locks, not a distributed lock
service.  Lease timing assumes workers' clocks roughly agree; pass
``now`` from one clock source where possible.  Fencing protects writes
that go through this store; a stale worker writing to some *other*
system must present the token there too for that system to reject it.
The claim is a bearer credential: anyone presenting the current owner
name and token can write, so keep claims out of logs other workers read.
"""

import math
import os
import sqlite3
import unicodedata
import threading
from dataclasses import dataclass

__all__ = ["Claim", "TicketStore"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id        TEXT PRIMARY KEY,
    title            TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'open',
    owner            TEXT,
    lease_expires_at REAL,
    fencing_token    INTEGER NOT NULL DEFAULT 0,
    result           TEXT
)
"""


def _nfc(value):
    """NFC form of an id, matching Ch. 1: one ticket, however the id's
    Unicode was stored by the system that handed it over."""
    return unicodedata.normalize("NFC", value) \
        if isinstance(value, str) else value


def _one_line(value, field):
    if not isinstance(value, str) or not value.strip() \
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(
            f"{field} must be one non-empty line of text without "
            f"control characters, got {value!r}; titles and results "
            f"flow into logs and reports, where a newline forges a "
            f"second record")
    return value


def _name(value, field):
    if not isinstance(value, str) or not value.strip() \
            or value != value.strip() \
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(
            f"{field} must be a non-empty string without surrounding "
            f"whitespace, got {value!r}")
    return value


def _finite(value, field):
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        raise ValueError(
            f"{field} must be a finite number, got {value!r}; an "
            f"infinite or NaN lease/clock would claim a ticket forever "
            f"because it could never expire or be recovered")
    return float(value)


def _lease(lease_seconds, now):
    """Validate a lease request; return the expiry time."""
    lease = _finite(lease_seconds, "lease_seconds")
    if lease <= 0:
        raise ValueError(
            f"lease_seconds must be positive, got {lease_seconds!r}; "
            f"pass a length such as 60 for a one-minute lease")
    expires = _finite(now, "now") + lease
    if not math.isfinite(expires):
        raise ValueError(
            f"lease expiry overflows: now={now!r} plus "
            f"lease_seconds={lease_seconds!r} is not finite; use a "
            f"realistic clock and lease length")
    return expires


@dataclass(frozen=True)
class Claim:
    ticket_id: str
    owner: str
    fencing_token: int
    lease_expires_at: float

    def __post_init__(self):
        _name(self.ticket_id, "claim.ticket_id")
        _name(self.owner, "claim.owner")
        # A float token (1.0) compares equal to 1 in SQLite; refuse
        # type-confused claims instead of letting them write.
        if isinstance(self.fencing_token, bool) \
                or not isinstance(self.fencing_token, int) \
                or self.fencing_token < 1:
            raise ValueError(
                f"claim.fencing_token must be a positive integer, got "
                f"{self.fencing_token!r}; use the Claim returned by "
                f"TicketStore.claim()")
        _finite(self.lease_expires_at, "claim.lease_expires_at")


class TicketStore:
    """SQLite-backed ticket store.  ``path`` may be a file path shared by
    several processes/workers, or ``":memory:"`` for one process.
    Usable as a context manager: ``with TicketStore(path) as store: ...``

    Every method takes an explicit ``now`` (seconds) so behaviour is
    deterministic and testable; production callers pass ``time.time()``.
    The default ``path=":memory:"`` store is private to this object:
    workers that must coordinate need one shared file path, or each
    can claim the "same" ticket in its own store.
    """

    def __init__(self, path=":memory:"):
        if isinstance(path, os.PathLike):
            path = os.fspath(path)
        if not isinstance(path, str) or not path:
            raise ValueError(
                f"path must be ':memory:' or a file path, got {path!r}")
        try:
            self._conn = sqlite3.connect(path, isolation_level=None,
                                         check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute(_SCHEMA)
        except sqlite3.Error as exc:
            raise ValueError(
                f"cannot open ticket store at {path!r}: {exc}; check "
                f"the directory exists and is writable, or use "
                f"':memory:' for a single-process store") from exc
        self._lock = threading.Lock()
        self._closed = False

    def _open_conn(self):
        if self._closed:
            raise RuntimeError(
                "this TicketStore is closed; open a new TicketStore "
                "instead of reusing a closed one")
        return self._conn

    def close(self):
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    def __enter__(self):
        self._open_conn()
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    # -- ticket lifecycle ----------------------------------------------
    def create_ticket(self, ticket_id, title):
        ticket_id = _nfc(ticket_id)
        _name(ticket_id, "ticket_id")
        _one_line(title, "title")
        with self._lock:
            try:
                self._open_conn().execute(
                    "INSERT INTO tickets (ticket_id, title) VALUES (?, ?)",
                    (ticket_id, title))
            except sqlite3.IntegrityError:
                raise ValueError(
                    f"ticket {ticket_id!r} already exists; call "
                    f"get({ticket_id!r}) to see it or choose a new "
                    f"ticket_id") from None

    def get(self, ticket_id):
        ticket_id = _nfc(ticket_id)
        _name(ticket_id, "ticket_id")
        with self._lock:
            row = self._open_conn().execute(
                "SELECT * FROM tickets WHERE ticket_id = ?",
                (ticket_id,)).fetchone()
        return dict(row) if row else None

    def claim(self, ticket_id, owner, lease_seconds, now):
        """Atomically claim an open or lease-expired ticket.

        Returns a :class:`Claim` with the new fencing token, or ``None``
        if another worker holds a live lease (or the ticket is done or
        does not exist -- call ``get`` to tell the three apart rather
        than retrying a mistyped id forever).  The conditional UPDATE
        is the atomic step: under concurrency exactly one claimant's
        update matches.
        """
        ticket_id, owner = _nfc(ticket_id), _nfc(owner)
        _name(ticket_id, "ticket_id")
        _name(owner, "owner")
        expires = _lease(lease_seconds, now)
        with self._lock:
            cur = self._open_conn().execute(
                """UPDATE tickets
                      SET status = 'claimed', owner = ?,
                          lease_expires_at = ?,
                          fencing_token = fencing_token + 1
                    WHERE ticket_id = ?
                      AND (status = 'open'
                           OR (status = 'claimed' AND lease_expires_at <= ?))
                   RETURNING fencing_token""",
                (owner, expires, ticket_id, float(now)))
            row = cur.fetchone()
        if row is None:
            return None
        return Claim(ticket_id, owner, row["fencing_token"], expires)

    def _write_if_current(self, sql, params):
        """Run a guarded write; True iff exactly one row matched the
        owner + fencing-token + live-lease guard."""
        with self._lock:
            cur = self._open_conn().execute(sql, params)
            return cur.rowcount == 1

    @staticmethod
    def _check_claim(claim, now):
        if not isinstance(claim, Claim):
            raise ValueError(
                f"claim must be the Claim returned by "
                f"TicketStore.claim(), got {claim!r}")
        # Re-validate fields: a Claim built by hand with type-confused
        # fields is refused here even if __post_init__ was bypassed.
        Claim(claim.ticket_id, claim.owner, claim.fencing_token,
              claim.lease_expires_at)
        return _finite(now, "now")

    @staticmethod
    def _claim_ids(claim):
        return _nfc(claim.ticket_id), _nfc(claim.owner)

    def heartbeat(self, claim: Claim, lease_seconds, now) -> bool:
        """Extend the lease.  False for a stale writer (token superseded)
        or an already-expired lease -- reclaim first, then work.  The
        lease only ever moves later: a heartbeat with a short
        ``lease_seconds`` cannot accidentally shorten a long lease and
        let another worker reclaim mid-task.  The frozen ``Claim`` is
        not updated: its ``lease_expires_at`` stays the original
        expiry, and the store's lease (``get``) is authoritative."""
        now = self._check_claim(claim, now)
        expires = _lease(lease_seconds, now)
        return self._write_if_current(
            """UPDATE tickets
                  SET lease_expires_at = MAX(lease_expires_at, ?)
                WHERE ticket_id = ? AND status = 'claimed' AND owner = ?
                  AND fencing_token = ? AND lease_expires_at > ?""",
            (expires, *self._claim_ids(claim),
             claim.fencing_token, now))

    def complete(self, claim: Claim, result, now) -> bool:
        """Mark the ticket done.  A stale writer's completion is rejected
        and cannot overwrite the current owner's work.  ``result`` must
        be a non-empty string; numbers and bytes are refused instead of
        being silently coerced by SQLite type affinity."""
        now = self._check_claim(claim, now)
        if not isinstance(result, str) or not result.strip():
            raise ValueError(
                f"result must be a non-empty string, got {result!r}; "
                f"serialize structured results first, e.g. "
                f"json.dumps(result)")
        _one_line(result, "result")
        return self._write_if_current(
            """UPDATE tickets SET status = 'done', result = ?
                WHERE ticket_id = ? AND status = 'claimed' AND owner = ?
                  AND fencing_token = ? AND lease_expires_at > ?""",
            (result, *self._claim_ids(claim), claim.fencing_token,
             now))

    def release(self, claim: Claim, now) -> bool:
        """Voluntarily return the ticket to the pool.  The fencing token
        is bumped so this claim can never write again.  Like every other
        write, release is refused after the lease expires: an expired
        ticket returns through ``recover_expired`` or the next claim,
        on the record, not through a stale owner's late release."""
        now = self._check_claim(claim, now)
        return self._write_if_current(
            """UPDATE tickets
                  SET status = 'open', owner = NULL,
                      lease_expires_at = NULL,
                      fencing_token = fencing_token + 1
                WHERE ticket_id = ? AND status = 'claimed' AND owner = ?
                  AND fencing_token = ? AND lease_expires_at > ?""",
            (*self._claim_ids(claim), claim.fencing_token, now))

    def recover_expired(self, now):
        """Crash recovery: return lease-expired claimed tickets to the
        pool, bumping each fencing token so the previous (presumed dead)
        owner is fenced even before anyone reclaims.  Returns the
        recovered ticket ids."""
        now = _finite(now, "now")
        with self._lock:
            rows = self._open_conn().execute(
                """UPDATE tickets
                      SET status = 'open', owner = NULL,
                          lease_expires_at = NULL,
                          fencing_token = fencing_token + 1
                    WHERE status = 'claimed' AND lease_expires_at <= ?
                   RETURNING ticket_id""",
                (now,)).fetchall()
        return sorted(r["ticket_id"] for r in rows)
