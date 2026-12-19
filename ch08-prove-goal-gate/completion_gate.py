"""Completion gate: a task closes only on evidence, not on assertion.

Chapter: 8 (prove-the-goal gate). Pattern: evidence-gated completion.
Threat: an agent declares a goal met -- possibly by feeding its own
``operator_input`` back in as if it were an observed fact -- and the
task closes with nothing independently witnessed.
Defence: fact criteria accept only hashed evidence from independent
witness sources; self-declared input never satisfies a fact gate;
distinct witnesses are counted, duplicates are not. Attestation
criteria accept a named person's attestation (never an ``agent_claim``),
optionally bound to one named attester. An empty gate, a zero-witness
fact criterion, or a duplicate criterion name is rejected outright:
each used to close vacuously.
Limits: checks the form and provenance labels of evidence, not the
truth of the underlying observation; witness identity must be
authenticated by the caller. Witness/submitter comparison folds case,
whitespace and Unicode compatibility forms; blank-looking ids are
rejected, settings that would silently do nothing (attester on a
fact, min_witnesses above 1 on an attestation) are rejected, and
evidence for an unknown criterion is named in the unmet reasons.
"""
import re
import threading
import unicodedata
from dataclasses import dataclass, field

SELF_DECLARED = frozenset({"operator_input", "self_declared", "agent_claim"})
INDEPENDENT_SOURCES = frozenset(
    {"recording_proxy", "tool_output", "external_verifier", "signed_bundle"})
# An attestation is a person standing behind a statement; an agent claim
# is exactly the self-declaration this gate exists to keep out.
_ATTESTATION_SOURCES = (SELF_DECLARED - {"agent_claim"}) | INDEPENDENT_SOURCES
_HASH = re.compile(r"[0-9a-f]{64}")
_MAX_CRITERIA = 10_000
_MAX_EVIDENCE = 100_000


def _identity(value):
    text = unicodedata.normalize("NFKC", value)
    text = "".join(c for c in text if c not in "\u200b\u200c\u200d\ufeff")
    return " ".join(text.split()).casefold()


def _clean_str(value, label, allow_empty=False):
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string, got "
                        f"{type(value).__name__}")
    value = value.strip()
    if not _identity(value) and not allow_empty:
        # Zero-width-only values look blank but survive strip(); they
        # must not count as a named witness, submitter or attester.
        raise ValueError(f"{label} must not be empty")
    if len(value) > 256:
        raise ValueError(f"{label} is too long (max 256 characters)")
    return value


@dataclass(frozen=True)
class Criterion:
    name: str
    kind: str = "fact"           # "fact" or "attestation"
    min_witnesses: int = 1
    attester: str = None         # attestation only: who must attest

    def __post_init__(self):
        object.__setattr__(self, "name", _clean_str(self.name, "criterion name"))
        kind = _clean_str(self.kind, "criterion kind").casefold()
        if kind not in ("fact", "attestation"):
            raise ValueError(
                f"unknown criterion kind {self.kind!r}; use 'fact' or "
                "'attestation'")
        object.__setattr__(self, "kind", kind)
        if isinstance(self.min_witnesses, bool) \
                or not isinstance(self.min_witnesses, int) \
                or self.min_witnesses < 1:
            raise ValueError(
                "min_witnesses must be a positive integer, got "
                f"{self.min_witnesses!r}; a fact criterion needing zero "
                "witnesses would close on assertion")
        if self.attester is not None:
            if kind != "attestation":
                raise ValueError(
                    "attester only binds an attestation criterion; on a "
                    "fact criterion it would silently bind nobody -- "
                    "use min_witnesses for facts")
            object.__setattr__(
                self, "attester", _clean_str(self.attester, "attester"))
        if kind == "attestation" and self.min_witnesses != 1:
            raise ValueError(
                "min_witnesses does not apply to an attestation "
                "criterion (one named attestation satisfies it); "
                "leave it at 1 so the setting cannot look like it "
                "demands more")


@dataclass(frozen=True)
class Evidence:
    criterion: str
    source_type: str             # e.g. "recording_proxy", "operator_input"
    submitted_by: str
    witness_id: str = None       # who/what independently witnessed it
    content_hash: str = None     # SHA-256 hex of the witnessed material

    def __post_init__(self):
        object.__setattr__(
            self, "criterion", _clean_str(self.criterion, "evidence criterion"))
        object.__setattr__(
            self, "source_type",
            _clean_str(self.source_type, "source_type").casefold())
        object.__setattr__(
            self, "submitted_by", _clean_str(self.submitted_by, "submitted_by"))
        if self.witness_id is not None:
            witness = _clean_str(self.witness_id, "witness_id",
                                 allow_empty=True)
            if witness and not _identity(witness):
                raise ValueError("witness_id must not be blank-looking "
                                 "(zero-width characters only)")
            object.__setattr__(self, "witness_id", witness or None)
        if self.content_hash is not None:
            if not isinstance(self.content_hash, str):
                raise TypeError("content_hash must be a SHA-256 hex string")
            object.__setattr__(
                self, "content_hash", self.content_hash.strip().casefold())


@dataclass
class GateResult:
    can_close: bool
    unmet: list = field(default_factory=list)  # human-readable reasons


class CompletionGate:
    def __init__(self, criteria):
        if isinstance(criteria, (str, bytes)) or criteria is None:
            raise TypeError("criteria must be an iterable of Criterion")
        criteria = tuple(criteria)
        if not criteria:
            raise ValueError(
                "a completion gate needs at least one criterion; an empty "
                "gate would close vacuously")
        if len(criteria) > _MAX_CRITERIA:
            raise ValueError(f"too many criteria (max {_MAX_CRITERIA})")
        names = set()
        for crit in criteria:
            if not isinstance(crit, Criterion):
                raise TypeError(
                    f"criteria must be Criterion objects, got "
                    f"{type(crit).__name__}")
            if _identity(crit.name) in names:
                raise ValueError(
                    f"duplicate criterion name {crit.name!r} (names "
                    "differing only by case/whitespace/Unicode form "
                    "count as duplicates); each criterion needs its "
                    "own name so evidence cannot be counted twice")
            names.add(_identity(crit.name))
        self.criteria = criteria  # tuple: cannot be cleared to force a close
        self._closed = False
        self._lock = threading.Lock()

    @property
    def closed(self):
        return self._closed

    def evaluate(self, evidence):
        if isinstance(evidence, (str, bytes)) or evidence is None:
            raise TypeError("evidence must be an iterable of Evidence")
        items = list(evidence)  # materialise once: generators included
        if len(items) > _MAX_EVIDENCE:
            raise ValueError(f"too much evidence (max {_MAX_EVIDENCE} items)")
        by_criterion = {}
        for i, item in enumerate(items):
            if not isinstance(item, Evidence):
                raise TypeError(
                    f"evidence[{i}] must be an Evidence object, got "
                    f"{type(item).__name__}")
            by_criterion.setdefault(item.criterion, []).append(item)
        unmet = []
        for crit in self.criteria:
            offered = by_criterion.get(crit.name, [])
            if crit.kind == "attestation":
                problem = self._attestation_problem(crit, offered)
                if problem:
                    unmet.append(problem)
                continue
            witnesses, rejected = set(), []
            for e in offered:
                reason = self._fact_rejection(e)
                if reason:
                    if reason not in rejected:
                        rejected.append(reason)
                else:
                    witnesses.add(_identity(e.witness_id))
            if len(witnesses) < crit.min_witnesses:
                message = (f"{crit.name}: needs {crit.min_witnesses} "
                           f"independent witness(es), has {len(witnesses)}")
                if rejected:
                    message += "; rejected: " + "; ".join(rejected)
                message += ("; supply hashed evidence from an independent "
                            "witness (recording_proxy, tool_output, "
                            "external_verifier or signed_bundle)")
                unmet.append(message)
        if unmet:
            # Evidence addressed to a name no criterion has (a typo is
            # the usual cause) otherwise vanishes silently.
            known = {crit.name for crit in self.criteria}
            unknown = sorted({name for name in by_criterion
                              if name not in known})[:5]
            if unknown:
                unmet.append(
                    "evidence was offered for unknown criterion "
                    + ", ".join(repr(name) for name in unknown)
                    + "; criterion names must match exactly (known: "
                    + ", ".join(sorted(known)[:5]) + ")")
        return GateResult(can_close=not unmet, unmet=unmet)

    @staticmethod
    def _fact_rejection(e):
        if e.source_type in SELF_DECLARED:
            return f"{e.source_type} is self-declared and never proves a fact"
        if e.source_type not in INDEPENDENT_SOURCES:
            return f"unknown source_type {e.source_type!r}"
        if not e.witness_id:
            return "no witness_id named"
        if _identity(e.witness_id) == _identity(e.submitted_by):
            return "witness is the submitter, not independent"
        if not e.content_hash or not _HASH.fullmatch(e.content_hash):
            return "content_hash is not a SHA-256 hex digest"
        return None

    @staticmethod
    def _attestation_problem(crit, offered):
        if not offered:
            who = f" from {crit.attester!r}" if crit.attester else ""
            return f"{crit.name}: no attestation supplied{who}"
        rejected = []
        for e in offered:
            if e.source_type == "agent_claim":
                rejected.append("an agent_claim is not an attestation")
            elif e.source_type not in _ATTESTATION_SOURCES:
                rejected.append(f"unknown source_type {e.source_type!r}")
            elif crit.attester and _identity(e.submitted_by) != \
                    _identity(crit.attester):
                rejected.append(
                    f"attested by {e.submitted_by!r}, must be "
                    f"{crit.attester!r}")
            else:
                return None
        return (f"{crit.name}: no valid attestation supplied; rejected: "
                + "; ".join(dict.fromkeys(rejected))
                + "; supply an operator_input/self_declared attestation"
                + (f" from {crit.attester!r}" if crit.attester else ""))

    def close(self, evidence):
        with self._lock:
            if self._closed:
                raise ValueError(
                    "completion gate is already closed; closing again "
                    "cannot re-open or re-prove it")
            result = self.evaluate(evidence)
            if not result.can_close:
                raise ValueError("completion gate not satisfied: "
                                 + "; ".join(result.unmet))
            self._closed = True
            return result
