"""Anchor-linked findings: validate finding anchors, export signed bundles.

Chapter: 2 (anchor-linked findings).
Pattern: every finding carries an *anchor* -- the id of the asset it was
observed on plus the SHA-256 witness hash of the request/response pair
that proves the observation (``artex_defense.evidence.witness_hash``).
Threat: findings detached from evidence.  An unanchored finding cannot be
reproduced or retested; two findings sharing one anchor are usually one
observation counted twice; a bundle edited after export quietly changes
what was reported.
Defence: reject any finding that is unanchored (missing asset, unknown
asset, missing/malformed witness hash), reject duplicate anchors and
duplicate finding ids, and export only a fully valid, non-empty set as an
HMAC-signed bundle (``artex_defense.evidence.sign_bundle``).  Export is
fail-closed: one bad finding blocks the whole bundle, so a partial export
can never look complete.  ``verify_export`` returns False -- never raises
-- for a malformed bundle, an unknown bundle version, or extra fields.
Limits: the witness hash proves the exported bundle matches the recorded
traffic and the key holder signed it.  It does not prove the observation
was truthful, that the traffic came from the named asset, or that the
severity judgement is right.  Key management is out of scope; use a long
random key (32 bytes or more) from a vault, never a typed password.
Ids are compared after Unicode NFC normalization, as in Ch. 1.  The
validator is stateless across calls and bundles carry no run id or
timestamp, so replay across runs is the caller's problem to bind.
"""

import re
import unicodedata
from dataclasses import dataclass

from artex_defense.evidence import sign_bundle, verify_bundle, witness_hash

__all__ = ["Finding", "Rejection", "AnchorValidator", "make_witness"]

_SEVERITIES = {"info", "low", "medium", "high", "critical"}
# fullmatch, not match-with-$: "$" also matches before a trailing
# newline, which would let "<digest>\n" pose as a second, distinct
# anchor for the same observation and defeat duplicate detection.
_WITNESS_RE = re.compile(r"[0-9a-f]{64}")
_FINDING_FIELDS = {"finding_id", "asset_id", "witness", "title", "severity"}


def make_witness(request: bytes, response: bytes) -> str:
    """Witness hash for one observed request/response pair.

    Both arguments must be bytes (the recorded traffic); encode text
    first, e.g. ``make_witness(req.encode(), resp.encode())``.
    """
    for name, value in (("request", request), ("response", response)):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"{name} must be bytes, got {type(value).__name__}; "
                f"encode text first, e.g. {name}.encode('utf-8')")
    return witness_hash(bytes(request), bytes(response))


@dataclass(frozen=True)
class Finding:
    finding_id: str
    asset_id: str          # the anchor: which authorized asset
    witness: str           # the anchor: hash of the proving traffic
    title: str
    severity: str

    def __post_init__(self):
        # Severity arrives from many tools as "High"/"HIGH"; normalize
        # case once here so validation and the signed bundle agree.
        # Ids and the witness are *not* trimmed or case-folded: a padded
        # or upper-case anchor is a different anchor, and the validator
        # rejects it with the reason instead of guessing.
        if isinstance(self.severity, str):
            object.__setattr__(self, "severity",
                               self.severity.strip().lower())

    @property
    def anchor(self):
        return (self.asset_id, self.witness)

    def as_dict(self):
        return {"finding_id": self.finding_id, "asset_id": self.asset_id,
                "witness": self.witness, "title": self.title,
                "severity": self.severity}


@dataclass(frozen=True)
class Rejection:
    finding_id: str
    reason: str


def _nfc(value):
    """NFC form of an id, matching Ch. 1: the same asset id stored
    decomposed (NFD) in one system and composed (NFC) in another is one
    asset, not an unknown one."""
    return unicodedata.normalize("NFC", value) if isinstance(value, str) \
        else value


def _bad_id(value):
    return (not isinstance(value, str) or not value.strip()
            or value != value.strip()
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value))


class AnchorValidator:
    """Validates findings against the known (authorized) asset ids."""

    def __init__(self, known_asset_ids, key: bytes):
        if not isinstance(key, (bytes, bytearray, memoryview)) or not key:
            raise ValueError(
                "a non-empty bytes signing key is required, e.g. "
                "AnchorValidator(asset_ids, key_from_vault); a str "
                "password is not a key -- use 32+ random bytes")
        if known_asset_ids is None or isinstance(known_asset_ids,
                                                 (str, bytes)):
            raise ValueError(
                f"known_asset_ids: expected an iterable of asset ids, "
                f"got {known_asset_ids!r}; a single string would be read "
                f"as one asset per character -- wrap it in a list")
        known = set()
        for asset_id in known_asset_ids:
            if _bad_id(asset_id):
                raise ValueError(
                    f"known_asset_ids: asset id must be a non-empty "
                    f"string without surrounding whitespace, "
                    f"got {asset_id!r}")
            known.add(_nfc(asset_id))
        # frozenset: the authorized set cannot be widened after
        # construction by mutating validator.known_asset_ids.
        self.known_asset_ids = frozenset(known)
        self._key = bytes(key)   # copy: later mutation of a bytearray
        #                          key must not change what verifies

    def validate(self, findings):
        """Split ``findings`` into (accepted, rejected).

        A finding is rejected when it is unanchored (no asset id, asset
        not in the known set, witness missing or not a SHA-256 hex
        digest), when its anchor duplicates an earlier accepted finding,
        or when its finding id repeats.  Malformed entries (not a
        Finding, wrong field types) are rejected with a reason, never
        raised: this is a validator, hostile input is expected.  The
        first finding with a given anchor wins; later duplicates are the
        ones rejected, so the outcome is deterministic for a given
        input order.
        """
        if findings is None or isinstance(findings, (str, bytes)):
            raise ValueError(
                f"findings: expected an iterable of Finding objects, "
                f"got {findings!r}; wrap a single finding in a list")
        accepted, rejected = [], []
        seen_ids, seen_anchors = set(), set()
        for f in findings:
            reason = self._check(f, seen_ids, seen_anchors)
            if reason is None:
                accepted.append(f)
                seen_ids.add(_nfc(f.finding_id))
                seen_anchors.add((_nfc(f.asset_id), f.witness))
            else:
                fid = getattr(f, "finding_id", None)
                rejected.append(Rejection(
                    fid if isinstance(fid, str) and fid.strip()
                    else "<no id>", reason))
        return accepted, rejected

    def _check(self, f, seen_ids, seen_anchors):
        if not isinstance(f, Finding):
            return (f"not a Finding (got {type(f).__name__}); construct "
                    f"Finding(finding_id, asset_id, witness, title, "
                    f"severity) -- see make_witness for the witness")
        if _bad_id(f.finding_id):
            return ("missing finding_id (a non-empty id without "
                    "surrounding whitespace is required)")
        if _nfc(f.finding_id) in seen_ids:
            return f"duplicate finding_id {f.finding_id}"
        if _bad_id(f.asset_id):
            return "unanchored: no asset_id"
        if _nfc(f.asset_id) not in self.known_asset_ids:
            return f"unanchored: asset {f.asset_id} is not a known asset"
        if not isinstance(f.witness, str) \
                or not _WITNESS_RE.fullmatch(f.witness):
            return ("unanchored: witness is not a SHA-256 hex digest "
                    "(64 lower-case hex characters, no surrounding "
                    "whitespace; use make_witness(request, response))")
        if not isinstance(f.title, str) or not f.title.strip():
            return "missing title"
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in f.title):
            return ("title contains control characters or newlines; "
                    "titles flow into reports and logs, where a newline "
                    "forges a second record -- clean it at the source")
        if f.severity not in _SEVERITIES:
            return (f"unknown severity {f.severity!r}; use one of "
                    f"{sorted(_SEVERITIES)}")
        if (_nfc(f.asset_id), f.witness) in seen_anchors:
            return (f"duplicate anchor: asset {f.asset_id} with this "
                    f"witness was already reported")
        return None

    def export_signed_bundle(self, findings):
        """Return ``{"version", "findings", "signature"}`` for a valid set.

        Findings are sorted by id so the signed bytes are deterministic.
        Raises ``ValueError`` listing every rejection if any finding is
        invalid -- export is all-or-nothing -- and refuses an empty set:
        a signed bundle of zero findings looks like a complete clean
        report, which is exactly the partial export this gate exists to
        prevent.
        """
        accepted, rejected = self.validate(findings)
        if rejected:
            detail = "; ".join(f"{r.finding_id}: {r.reason}" for r in rejected)
            raise ValueError(f"refusing to export invalid findings: {detail}")
        if not accepted:
            raise ValueError(
                "refusing to export an empty bundle: pass at least one "
                "valid finding; an empty signed bundle would look like "
                "a complete report with no findings")
        body = {"version": 1,
                "findings": [f.as_dict() for f in
                             sorted(accepted, key=lambda f: f.finding_id)]}
        return {**body, "signature": sign_bundle(body, self._key)}

    def verify_export(self, bundle) -> bool:
        """True only if the bundle has exactly the expected shape and
        version, the signature matches, *and* every finding in the
        bundle still passes anchor validation (defence in depth against
        a bundle signed by a key holder who skipped validation).

        A bundle is attacker-controlled input, so every malformed shape
        returns False instead of raising.
        """
        if not isinstance(bundle, dict):
            return False
        if set(bundle) != {"version", "findings", "signature"}:
            return False
        if bundle["version"] != 1 or isinstance(bundle["version"], bool):
            return False
        if not isinstance(bundle["signature"], str) \
                or not isinstance(bundle["findings"], list) \
                or not bundle["findings"]:
            return False
        body = {"version": bundle["version"],
                "findings": bundle["findings"]}
        if not verify_bundle(body, self._key, bundle["signature"]):
            return False
        findings = []
        for entry in bundle["findings"]:
            if not isinstance(entry, dict) \
                    or set(entry) != _FINDING_FIELDS:
                return False
            findings.append(Finding(**entry))
        _, rejected = self.validate(findings)
        return not rejected
