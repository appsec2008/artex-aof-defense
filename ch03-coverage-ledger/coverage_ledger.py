"""Coverage ledger: honest accounting of mandatory test classes.

Chapter: 3 (coverage ledger).
Pattern: the engagement defines *mandatory classes* of checks up front.
Each class moves through not_started -> in_progress -> reported ->
verified.  Only "verified" -- a report backed by evidence a reviewer can
inspect -- closes a class.
Threat: inflated coverage.  A class marked done on the strength of an
agent's say-so ("reported", no evidence), a denominator quietly shrunk by
dropping hard classes or marking them not-applicable without approval, or
a headline percentage that counts reported classes as closed.
Defence: the denominator is fixed at construction from the mandatory
classes and can only shrink through an approved, justified
not-applicable decision.  "reported" never closes a class, with or
without evidence; "verified" requires an evidence reference, and a
verified class can only be reopened through ``invalidate`` with a
reason -- never quietly un-closed by recording another status.  Unknown
classes are refused, so invented easy classes cannot dilute the
denominator.  ``audit_claim`` compares any claimed percentage against the
honest figure and flags inflation; a non-finite or out-of-range claim is
refused instead of being waved through as honest.  The history is
append-only from outside: ``ledger.history`` hands back a copy.
Limits: the ledger enforces the accounting rules; it cannot judge whether
the evidence behind a "verified" class is actually good, whether the
approver was independent of the person requesting not-applicable, or
whether the mandatory class list was complete in the first place.
Reviewers still have to open the evidence.
"""

import math
import unicodedata
from dataclasses import dataclass, field

__all__ = ["CoverageLedger", "CoverageSummary", "ClaimAudit", "STATUSES"]

STATUSES = ("not_started", "in_progress", "reported", "verified",
            "not_applicable")


@dataclass
class CoverageSummary:
    mandatory: int            # classes defined up front
    denominator: int          # mandatory minus approved not-applicable
    closed: int               # verified classes
    reported_unverified: int  # reported but not verified (never closed)
    honest_coverage: float    # closed / denominator, percent; None if 0
    counts: dict = field(default_factory=dict)


@dataclass
class ClaimAudit:
    claimed: float
    honest: float
    inflated: bool
    inflated_by: float        # percentage points above the honest figure


def _text(value, name):
    """Optional text field: None, or a string without control
    characters (evidence references, justifications and approver names
    flow into reports and history, where a newline forges a record).
    Anything else is refused with a message naming the field instead of
    an AttributeError deep in a .strip() call."""
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{name} must be a string, got {value!r}")
    if value is not None and any(ord(c) < 0x20 or ord(c) == 0x7F
                                 for c in value):
        raise ValueError(
            f"{name} must not contain control characters or newlines, "
            f"got {value!r}")
    return value


def _nfc(value):
    """NFC form of a class name, matching Ch. 1 id handling."""
    return unicodedata.normalize("NFC", value) \
        if isinstance(value, str) else value


def _filled(value):
    return bool(value and value.strip())


class CoverageLedger:
    def __init__(self, mandatory_classes):
        if mandatory_classes is None or isinstance(mandatory_classes,
                                                   (str, bytes)):
            raise ValueError(
                f"mandatory_classes: expected an iterable of class "
                f"names, got {mandatory_classes!r}; a single string "
                f"would be read as one class per character -- wrap it "
                f"in a list, e.g. [{mandatory_classes!r}]")
        classes = [_nfc(c) for c in mandatory_classes]
        if not classes:
            raise ValueError("at least one mandatory class is required")
        for name in classes:
            if not isinstance(name, str) or not name.strip() \
                    or name != name.strip() \
                    or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
                raise ValueError(
                    f"mandatory class names must be non-empty strings "
                    f"without surrounding whitespace, got {name!r}; "
                    f"clean the name so record() can match it exactly")
        if len(set(classes)) != len(classes):
            raise ValueError("mandatory classes must be unique")
        self._state = {c: {"status": "not_started", "evidence": None}
                       for c in classes}
        self._history = []

    @property
    def history(self):
        """Append-only record of every accepted change (a copy, so the
        audit trail cannot be edited or forged by mutating the list)."""
        return [dict(entry) for entry in self._history]

    def _entry(self, class_name):
        class_name = _nfc(class_name)
        if not isinstance(class_name, str) or class_name not in self._state:
            raise ValueError(
                f"unknown class {class_name!r}: not in the mandatory "
                f"set {sorted(self._state)}; invented classes cannot "
                f"change the denominator")
        return self._state[class_name]

    # -- recording ------------------------------------------------------
    def record(self, class_name, status, evidence_ref=None,
               justification=None, approved_by=None):
        """Move one mandatory class to ``status``, enforcing the rules.

        Status names are case-insensitive ("Verified" is accepted).
        Raises ``ValueError`` for an unknown class, an unknown status,
        "verified" without evidence, "not_applicable" without both a
        justification and an approver, or any attempt to move a verified
        class to another status -- use ``invalidate`` with a reason to
        reopen a closed class, so the reopening is on the record.  A
        rejected record changes nothing.  Returns the new status.
        """
        class_name = _nfc(class_name)
        entry = self._entry(class_name)
        if isinstance(status, str):
            status = status.strip().lower()
        if status not in STATUSES:
            raise ValueError(
                f"unknown status {status!r}; use one of {list(STATUSES)}")
        _text(evidence_ref, "evidence_ref")
        _text(justification, "justification")
        _text(approved_by, "approved_by")
        old = entry["status"]
        if old == "verified" and status != "verified":
            raise ValueError(
                f"{class_name}: a verified class cannot be moved to "
                f"{status!r} by record(); call invalidate(class_name, "
                f"reason) to reopen it on the record")
        if old == "verified" and status == "verified" \
                and evidence_ref != entry["evidence"]:
            raise ValueError(
                f"{class_name}: already verified against "
                f"{entry['evidence']!r}; swapping the evidence by "
                f"re-recording would replace what a reviewer approved "
                f"-- call invalidate(class_name, reason) first, then "
                f"record the new verification")
        if status == "verified" and not _filled(evidence_ref):
            raise ValueError(
                f"{class_name}: 'verified' requires an evidence reference; "
                f"a report without evidence does not close a class")
        if status == "not_applicable" and not (
                _filled(justification) and _filled(approved_by)):
            raise ValueError(
                f"{class_name}: 'not_applicable' requires a justification "
                f"and an approver; the denominator cannot shrink silently")
        entry["status"] = status
        entry["evidence"] = evidence_ref
        self._history.append(
            {"class": class_name, "from": old, "to": status,
             "evidence": evidence_ref, "justification": justification,
             "approved_by": approved_by})
        return status

    def invalidate(self, class_name, reason):
        """Reopen a verified class whose evidence no longer holds up.

        Only a verified class can be invalidated: invalidating a class
        that was never closed would fabricate a "reported" class, and
        invalidating a not-applicable decision would silently move the
        denominator -- reverse that decision with ``record`` instead.
        """
        class_name = _nfc(class_name)
        entry = self._entry(class_name)
        _text(reason, "reason")
        if not _filled(reason):
            raise ValueError("invalidating evidence requires a reason")
        old = entry["status"]
        if old != "verified":
            raise ValueError(
                f"{class_name}: only a verified class can be "
                f"invalidated; this class is {old!r}, so there is no "
                f"closing evidence to withdraw")
        self._state[class_name] = {"status": "reported", "evidence": None}
        self._history.append(
            {"class": class_name, "from": old, "to": "reported",
             "evidence": None,
             "justification": f"evidence invalidated: {reason}",
             "approved_by": None})

    def status(self, class_name):
        return self._entry(class_name)["status"]

    def evidence(self, class_name):
        """The evidence reference recorded for a class, or None."""
        return self._entry(class_name)["evidence"]

    def is_closed(self, class_name) -> bool:
        """A class is closed only when verified with evidence."""
        return self.status(class_name) == "verified"

    # -- accounting -----------------------------------------------------
    def summary(self) -> CoverageSummary:
        counts = {s: 0 for s in STATUSES}
        for entry in self._state.values():
            counts[entry["status"]] += 1
        mandatory = len(self._state)
        denominator = mandatory - counts["not_applicable"]
        closed = counts["verified"]
        honest = (100.0 * closed / denominator) if denominator else None
        return CoverageSummary(
            mandatory=mandatory, denominator=denominator, closed=closed,
            reported_unverified=counts["reported"],
            honest_coverage=honest, counts=counts)

    def audit_claim(self, claimed_percent, tolerance=0.5) -> ClaimAudit:
        """Flag a claimed coverage percentage above the honest figure.

        ``tolerance`` (percentage points) absorbs rounding in a headline
        number; anything beyond it is inflation -- typically reported
        classes counted as closed, or a shrunk denominator.  A claim
        that is not a finite percentage between 0 and 100 is refused:
        NaN compares false against everything, so without this check a
        NaN claim would audit as "not inflated".
        """
        for name, value in (("claimed_percent", claimed_percent),
                            ("tolerance", tolerance)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                raise ValueError(
                    f"{name} must be a finite number, got {value!r}")
        if not 0 <= claimed_percent <= 100:
            raise ValueError(
                f"claimed_percent must be between 0 and 100, got "
                f"{claimed_percent!r}; pass a percentage such as 80, "
                f"not a fraction such as 0.8 unless you mean 0.8%")
        if tolerance < 0 or tolerance > 100:
            raise ValueError(
                f"tolerance must be between 0 and 100 percentage "
                f"points, got {tolerance!r}; a tolerance above 100 "
                f"would wave through any claim, however inflated")
        honest = self.summary().honest_coverage
        if honest is None:
            raise ValueError("no applicable mandatory classes; "
                             "a coverage percentage is meaningless")
        inflated_by = claimed_percent - honest
        return ClaimAudit(claimed=claimed_percent, honest=honest,
                          inflated=inflated_by > tolerance,
                          inflated_by=max(0.0, inflated_by))
