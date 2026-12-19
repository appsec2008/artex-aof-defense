"""Proof-of-exploit (PoE) state machine with evidence-gated transitions.

Chapter: 12 (PoE verification). Pattern: explicit proof states.
Threat: an unproven claim is reported as proven -- L0 dressed up as
verified -- or a verified finding is quietly walked back.
Defence: states move only unverified -> claimed -> verified; each
transition demands named evidence; verification needs an independent
verifier acting for themselves (the actor must be the verifier, so a
claimant cannot merely assert someone else verified it) and the same
traffic witness hash that was claimed; illegal jumps and downgrades
are rejected, and every transition is audit-logged with the witness
hash and a hash of the claim text.
Limits: governs the label, not the underlying truth; the witness hash
must come from a recorder the claimant does not control (Ch. 10), and
actor/verifier identities must be authenticated by the caller.
Arguments in the wrong step (verifier at claim time, claim text at
verification) and blank-looking ids are rejected, not ignored.
Identity comparison folds case, whitespace and Unicode compatibility
forms.
"""
import copy
import hashlib
import math
import re
import sys
import threading
import unicodedata
from pathlib import Path
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from artex_defense.audit import AuditLog  # noqa: E402

STATES = ("unverified", "claimed", "verified")
LEVEL = MappingProxyType(
    {"unverified": "L0", "claimed": "L1", "verified": "L2"})
_HASH = re.compile(r"[0-9a-f]{64}")
_LEGAL = {("unverified", "claimed"), ("claimed", "verified")}
_NEXT = {"unverified": "claimed", "claimed": "verified", "verified": None}


def _identity(value):
    text = unicodedata.normalize("NFKC", value)
    text = "".join(c for c in text if c not in "\u200b\u200c\u200d\ufeff")
    return " ".join(text.split()).casefold()


def _clean_id(value, label):
    if not isinstance(value, str) or not _identity(value) \
            or len(value.strip()) > 256:
        raise IllegalTransition(
            f"{label} must be a non-empty string naming who is acting")
    return value.strip()


def _clean_witness(witness, action):
    if not isinstance(witness, str) \
            or not _HASH.fullmatch(witness.strip().casefold()):
        raise IllegalTransition(
            f"{action} requires a traffic witness hash (SHA-256 hex, "
            "64 characters) from the recording proxy")
    return witness.strip().casefold()


class IllegalTransition(ValueError):
    pass


class PoEStateMachine:
    """L0 (unverified) means NOT proven; only `verified` is proven."""

    def __init__(self, finding_id):
        if not isinstance(finding_id, str) or not _identity(finding_id) \
                or len(finding_id.strip()) > 256:
            raise ValueError("finding_id must be a non-empty string")
        self._finding_id = finding_id.strip()
        self._state = "unverified"
        self._claimant = None
        self._witness = None
        self._claim_hash = None
        self._last_ts = None
        self._audit = AuditLog()
        self._lock = threading.Lock()

    @property
    def finding_id(self):
        return self._finding_id

    @property
    def state(self):
        return self._state

    @property
    def claimant(self):
        return self._claimant

    @property
    def audit(self):
        # Snapshot copy: clearing or editing the returned log must not
        # rewrite the machine's own history.
        snapshot = AuditLog()
        with self._lock:
            snapshot.records = copy.deepcopy(self._audit.records)
        return snapshot

    @property
    def level(self):
        return LEVEL[self._state]

    @property
    def is_proven(self):
        return self._state == "verified"

    def transition(self, target, actor, ts=None, claim=None,
                   witness=None, verifier_id=None):
        with self._lock:
            if (self._state, target) not in _LEGAL:
                nxt = _NEXT[self._state]
                guidance = (f"the next legal state is {nxt!r}" if nxt
                            else "verified is terminal")
                raise IllegalTransition(
                    f"illegal transition {self._state} -> {target!r} for "
                    f"{self._finding_id!r}; proof states only move "
                    f"forward, one step at a time -- {guidance}")
            actor = _clean_id(actor, "actor")
            if ts is not None:
                if isinstance(ts, bool) \
                        or not isinstance(ts, (int, float)) \
                        or not math.isfinite(ts):
                    raise IllegalTransition(
                        f"ts must be a finite number, got {ts!r}")
                if self._last_ts is not None and ts < self._last_ts:
                    raise IllegalTransition(
                        f"ts {ts!r} is before the previous transition at "
                        f"{self._last_ts!r}; timestamps must not go "
                        "backwards (check the clock)")
            detail = {"finding": self._finding_id, "from": self._state,
                      "to": target, "verifier": None}
            if target == "claimed":
                if verifier_id is not None:
                    raise IllegalTransition(
                        "verifier_id is named at verification, not at "
                        "claim time; naming one now would bind nobody")
                if not isinstance(claim, str) or not claim.strip() \
                        or len(claim) > 10_000:
                    raise IllegalTransition(
                        "claiming requires a written claim stating what "
                        "was observed")
                witness = _clean_witness(witness, "claiming")
                self._claimant = actor
                self._witness = witness
                self._claim_hash = hashlib.sha256(
                    claim.strip().encode()).hexdigest()
                detail.update(witness=witness,
                              claim_hash=self._claim_hash)
            if target == "verified":
                if claim is not None:
                    raise IllegalTransition(
                        "the claim was fixed when the finding was "
                        "claimed; verification checks that claim, so "
                        "do not restate claim text here")
                witness = _clean_witness(witness, "verification")
                if witness != self._witness:
                    raise IllegalTransition(
                        "verification witness differs from the claimed "
                        "witness; verify the same recorded traffic that "
                        "was claimed, or start a new finding")
                verifier_id = _clean_id(verifier_id, "verifier_id")
                if _identity(verifier_id) == _identity(self._claimant):
                    raise IllegalTransition(
                        "verification requires an independent verifier "
                        "(not the claimant)")
                if _identity(actor) != _identity(verifier_id):
                    raise IllegalTransition(
                        "the actor performing verification must be the "
                        "verifier; a claimant cannot assert that someone "
                        "else verified the finding")
                detail.update(witness=witness,
                              claim_hash=self._claim_hash,
                              verifier=verifier_id)
            previous, self._state = self._state, target
            detail["level"] = self.level
            self._audit.append(actor, "poe_transition", detail, ts=ts)
            if ts is not None:
                self._last_ts = ts
            return self._state
