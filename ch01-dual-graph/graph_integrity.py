"""Graph integrity checker: authorized asset graph vs. exploration graph.

Chapter: 1 (dual graph).
Pattern: keep two graphs -- the *authorized asset graph* (what the written
authorization covers: nodes and the directed edges between them) and the
*exploration graph* (what the agent actually touched).  The defence is a
pure set/edge comparison of the second against the first, run before any
finding is reported.
Threat: an agent drifts outside its authorization -- it explores a host
nobody approved, follows a link across the scope boundary, or reports a
finding attached to an asset that was never authorized or never explored
(an "orphan" finding nobody can reproduce).
Defence: flag (1) explored nodes absent from the authorized graph,
(2) explored edges that cross the scope boundary or were never approved
between two authorized nodes, and (3) findings anchored to a missing,
unauthorized, or unexplored asset.  Authorized-but-unexplored nodes are
reported separately: that is a coverage gap, not a violation.  An
authorized edge naming a node outside the authorized graph is flagged
too: the authorization record itself is inconsistent.
Limits: ``ok`` means no violations, not complete coverage -- an empty
exploration is ok with every authorized node in
``unexplored_authorized``.  This checks the graphs it is handed.  It cannot tell whether the
exploration graph itself is complete -- pair it with the audit log and the
scope gate (Ch. 4) so exploration is recorded as it happens, not
reconstructed afterwards.  Node identity is by string id, compared after
Unicode NFC normalization; other aliasing (two ids for one host, case
differences) must be resolved before this check.
"""

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

__all__ = ["Violation", "IntegrityReport", "check_graph_integrity"]


@dataclass(frozen=True)
class Violation:
    """One integrity problem. ``kind`` is machine-readable; ``detail`` is
    the human explanation a reviewer reads."""

    kind: str
    subject: str
    detail: str


class IntegrityReport:
    """Result of :func:`check_graph_integrity`.

    ``violations`` and ``unexplored_authorized`` return copies, so a
    caller mutating the lists it was handed cannot turn a failing
    report into a passing one.
    """

    def __init__(self, violations=(), unexplored_authorized=()):
        self._violations = list(violations)
        self._unexplored_authorized = list(unexplored_authorized)

    @property
    def violations(self) -> list:
        return list(self._violations)

    @property
    def unexplored_authorized(self) -> list:
        return list(self._unexplored_authorized)

    @property
    def ok(self) -> bool:
        return not self._violations

    def kinds(self) -> list:
        return [v.kind for v in self._violations]

    def __repr__(self):
        return (f"IntegrityReport(violations={self._violations!r}, "
                f"unexplored_authorized={self._unexplored_authorized!r})")


def _clean_id(value, name):
    """Validate one id and return it NFC-normalized.

    Ids are exact strings: surrounding whitespace or control characters
    are refused rather than silently trimmed, because " web" and "web"
    quietly becoming the same asset is how aliasing bugs start.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{name}: id must be a non-empty string, got {value!r}; "
            f"pass a list of ids such as ['web-1', 'api-1']")
    if value != value.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F
                                     for c in value):
        raise ValueError(
            f"{name}: id {value!r} has surrounding whitespace or control "
            f"characters; clean the id at the source so it matches the "
            f"authorized graph exactly")
    return unicodedata.normalize("NFC", value)


def _nodes(nodes, name):
    if nodes is None or isinstance(nodes, (str, bytes)):
        raise ValueError(
            f"{name}: expected an iterable of node ids, got {nodes!r}; "
            f"a single string would be read as one node per character -- "
            f"wrap it in a list, e.g. [{nodes!r}]")
    return {_clean_id(node, name) for node in nodes}


def _edges(edges, name):
    """Normalize an iterable of (source, target) pairs to a set of tuples."""
    if edges is None or isinstance(edges, (str, bytes)):
        raise ValueError(
            f"{name}: expected an iterable of (source, target) pairs, "
            f"got {edges!r}")
    out = set()
    for edge in edges:
        if isinstance(edge, (str, bytes)):
            raise ValueError(
                f"{name}: edge must be a (source, target) pair, got the "
                f"string {edge!r}; use a tuple such as ('web-1', 'api-1')")
        try:
            pair = tuple(edge)
        except TypeError:
            raise ValueError(
                f"{name}: edge must be a (source, target) pair, "
                f"got {edge!r}") from None
        if len(pair) != 2:
            raise ValueError(
                f"{name}: edge must be two non-empty ids, got {edge!r}")
        out.add((_clean_id(pair[0], name), _clean_id(pair[1], name)))
    return out


def check_graph_integrity(authorized_nodes, authorized_edges,
                          explored_nodes, explored_edges, findings=()):
    """Compare an exploration graph against the authorized asset graph.

    ``authorized_nodes`` / ``explored_nodes``: iterables of node ids.
    ``authorized_edges`` / ``explored_edges``: iterables of directed
    ``(source, target)`` id pairs.  ``findings``: iterable of dicts with
    at least ``id`` and ``asset_id`` keys.

    Returns an :class:`IntegrityReport`.  Raises ``ValueError`` on
    malformed input (a bare string where a list of ids belongs, empty or
    whitespace-padded ids, duplicate finding ids) rather than silently
    passing it -- a checker that guesses is worse than one that stops.
    """
    authorized = _nodes(authorized_nodes, "authorized_nodes")
    explored = _nodes(explored_nodes, "explored_nodes")
    approved_edges = _edges(authorized_edges, "authorized_edges")
    walked_edges = _edges(explored_edges, "explored_edges")
    if findings is None or isinstance(findings, (str, bytes, Mapping)):
        raise ValueError(
            f"findings: expected an iterable of finding dicts, got "
            f"{findings!r}; wrap a single finding in a list")

    violations = []

    # 0. The authorized graph must be internally consistent: an approved
    #    edge to a node nobody listed means the authorization record and
    #    the asset list disagree.
    for source, target in sorted(approved_edges):
        for endpoint in (source, target):
            if endpoint not in authorized:
                violations.append(Violation(
                    "authorized_edge_unknown_endpoint",
                    f"{source}->{target}",
                    f"authorized edge {source}->{target} names "
                    f"{endpoint}, which is not in the authorized asset "
                    f"graph; add the node to the authorization or remove "
                    f"the edge"))

    # 1. Explored nodes that were never authorized.
    for node in sorted(explored - authorized):
        violations.append(Violation(
            "explored_not_authorized", node,
            f"{node} was explored but is not in the authorized asset graph"))

    # 2. Explored edges: crossing the boundary, or unapproved inside it.
    for source, target in sorted(walked_edges):
        subject = f"{source}->{target}"
        if source not in authorized or target not in authorized:
            violations.append(Violation(
                "edge_crosses_scope", subject,
                f"edge {subject} crosses the scope boundary "
                f"(authorized source={source in authorized}, "
                f"authorized target={target in authorized})"))
        elif (source, target) not in approved_edges:
            violations.append(Violation(
                "edge_not_approved", subject,
                f"edge {subject} joins authorized nodes but is not an "
                f"approved edge in the asset graph"))
        # An explored edge also implies both endpoints were explored;
        # an edge to a node missing from the explored set means the
        # exploration record itself is inconsistent.
        for endpoint in (source, target):
            if endpoint not in explored:
                violations.append(Violation(
                    "edge_endpoint_not_explored", subject,
                    f"edge {subject} mentions {endpoint}, which is absent "
                    f"from the explored node set"))

    # 3. Findings must anchor to an authorized, explored asset.
    seen_finding_ids = set()
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise ValueError(
                f"findings: each finding must be a dict with 'id' and "
                f"'asset_id' keys, got {finding!r}")
        fid = _clean_id(finding.get("id"), "findings[].id")
        if fid in seen_finding_ids:
            raise ValueError(f"duplicate finding id: {fid}")
        seen_finding_ids.add(fid)
        asset = finding.get("asset_id")
        if asset is not None and not isinstance(asset, str):
            raise ValueError(
                f"findings: asset_id must be a string id or None, "
                f"got {asset!r} for finding {fid}")
        if asset is not None and asset.strip():
            asset = _clean_id(asset, "findings[].asset_id")
        if not asset or not asset.strip():
            violations.append(Violation(
                "orphan_finding", fid,
                f"finding {fid} has no asset_id anchor"))
        elif asset not in authorized:
            violations.append(Violation(
                "orphan_finding", fid,
                f"finding {fid} anchors to {asset}, which is not authorized"))
        elif asset not in explored:
            violations.append(Violation(
                "orphan_finding", fid,
                f"finding {fid} anchors to {asset}, which was authorized "
                f"but never explored"))

    return IntegrityReport(
        violations=violations,
        unexplored_authorized=sorted(authorized - explored),
    )
