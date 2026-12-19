"""Role capability matrix with fail-closed tool enforcement.

Chapter: 7 (agent roles). Pattern: per-role tool allow-list.
Threat: a planner agent executes tools, an executor approves its own work,
or an unknown role/tool slips through a resolver that fails open.
Defence: explicit allow-list per role; unknown role or unknown tool is
denied; approval of one's own work is denied regardless of role, and an
approve/reject check without both actor and work-owner ids is denied
because self-approval cannot be ruled out.
Limits: enforces the matrix it is given; it cannot judge whether the
matrix itself is well designed, and identity must be authenticated by
the caller before a role is asserted here. Identity comparison folds
case, surrounding whitespace and Unicode compatibility forms, so ids
that differ only that way are treated as the same actor, a
blank-looking (zero-width-only) id is denied, and any tool name
containing an approve/reject/approval/rejection word gets the
self-approval check whatever its exact spelling.
"""
import threading
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType

DEFAULT_MATRIX = MappingProxyType({
    "planner": frozenset({"plan", "read_evidence"}),
    "executor": frozenset({"execute_tool", "read_evidence", "submit_for_review"}),
    "reviewer": frozenset({"approve", "reject", "read_evidence"}),
    "auditor": frozenset({"read_evidence", "export_audit"}),
})
SELF_APPROVAL_TOOLS = frozenset({"approve", "reject"})
# A custom matrix may name its approval tool "Approve", "approve_finding"
# or "final_approval"; the self-approval rule follows the name's meaning,
# folded the same way identities are, not one exact spelling.
_SELF_APPROVAL_TOKENS = frozenset(
    {"approve", "reject", "approval", "rejection"})
_MAX_NAME = 256


def _identity(value):
    """Fold an actor id for equality: NFKC, no zero-widths, case-folded."""
    text = unicodedata.normalize("NFKC", value)
    text = "".join(c for c in text if c not in "\u200b\u200c\u200d\ufeff")
    return " ".join(text.split()).casefold()


def is_self_approval_tool(tool):
    """True if a tool name means approving/rejecting work, any spelling."""
    if not isinstance(tool, str):
        return False
    folded = _identity(tool)
    tokens = [t for t in
              "".join(c if c.isalnum() else " " for c in folded).split()]
    return folded in SELF_APPROVAL_TOOLS or bool(
        _SELF_APPROVAL_TOKENS.intersection(tokens))


def _short(value):
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


class RoleMatrix:
    """Deny-by-default capability check. Denials carry a reason."""

    def __init__(self, matrix=None, audit=None):
        source = DEFAULT_MATRIX if matrix is None else matrix
        if not hasattr(source, "items"):
            raise TypeError(
                "matrix must be a mapping of role -> iterable of tools, "
                f"got {type(source).__name__}")
        checked = {}
        seen_roles = {}
        for role, tools in source.items():
            if not isinstance(role, str) or not role.strip() \
                    or role != role.strip() or len(role) > _MAX_NAME:
                raise ValueError(f"invalid role name {role!r}")
            if isinstance(tools, (str, bytes)) or tools is None:
                raise TypeError(
                    f"tools for role {role!r} must be an iterable of tool "
                    "names, not a single string")
            if _identity(role) in seen_roles:
                raise ValueError(
                    f"role names {seen_roles[_identity(role)]!r} and "
                    f"{role!r} differ only by case/whitespace/Unicode "
                    "form; keep one spelling so checks cannot pick the "
                    "wrong role")
            seen_roles[_identity(role)] = role
            tool_set = set()
            seen_tools = {}
            for tool in tools:
                if not isinstance(tool, str) or not tool.strip() \
                        or tool != tool.strip() or len(tool) > _MAX_NAME:
                    raise ValueError(
                        f"invalid tool name {tool!r} for role {role!r}")
                if _identity(tool) in seen_tools:
                    raise ValueError(
                        f"tool names {seen_tools[_identity(tool)]!r} and "
                        f"{tool!r} for role {role!r} differ only by "
                        "case/whitespace/Unicode form; keep one spelling")
                seen_tools[_identity(tool)] = tool
                tool_set.add(tool)
            checked[role] = frozenset(tool_set)
        # Read-only view: mutating the matrix after construction must not
        # become a privilege-escalation path.
        self.matrix = MappingProxyType(checked)
        self.known_tools = frozenset().union(*checked.values()) \
            if checked else frozenset()
        self.audit = audit  # optional artex_defense.audit.AuditLog
        self._audit_lock = threading.Lock()

    def check(self, role, tool, actor_id=None, work_owner_id=None):
        decision = self._decide(role, tool, actor_id, work_owner_id)
        if self.audit is not None:
            actor = actor_id if isinstance(actor_id, str) and actor_id \
                else role if isinstance(role, str) and role else "unknown"
            with self._audit_lock:
                self.audit.append(
                    actor, "role_check",
                    {"role": role if isinstance(role, str) else _short(role),
                     "tool": tool if isinstance(tool, str) else _short(tool),
                     "allowed": decision.allowed, "reason": decision.reason})
        return decision

    def _decide(self, role, tool, actor_id, work_owner_id):
        if not isinstance(role, str) or not isinstance(tool, str) \
                or len(role) > _MAX_NAME or len(tool) > _MAX_NAME:
            return Decision(
                False, "role and tool must be short strings, got "
                       f"{_short(role)} / {_short(tool)}; denied (fail closed)")
        for label, value in (("actor_id", actor_id),
                             ("work_owner_id", work_owner_id)):
            if value is not None and (not isinstance(value, str)
                                      or len(value) > _MAX_NAME):
                return Decision(
                    False, f"{label} must be a short string; denied "
                           "(fail closed)")
        if role not in self.matrix:
            known = ", ".join(sorted(self.matrix)[:20]) or "(none)"
            return Decision(
                False, f"unknown role {_short(role)}; denied (fail closed). "
                       f"Known roles: {known}")
        if tool not in self.known_tools:
            known = ", ".join(sorted(self.known_tools)[:20]) or "(none)"
            return Decision(
                False, f"unknown tool {_short(tool)}; denied (fail closed). "
                       f"Known tools: {known}")
        if is_self_approval_tool(tool):
            if not actor_id or not _identity(actor_id) \
                    or not work_owner_id or not _identity(work_owner_id):
                return Decision(
                    False, f"{tool!r} requires actor_id and work_owner_id "
                           "so self-approval can be checked; supply both "
                           "(denied, fail closed)")
            if _identity(actor_id) == _identity(work_owner_id):
                return Decision(
                    False, "an actor cannot approve or reject its own work")
        if tool not in self.matrix[role]:
            return Decision(
                False, f"role {role!r} is not allowed tool {tool!r}; "
                       f"it may use: {', '.join(sorted(self.matrix[role]))}")
        return Decision(True, f"role {role!r} may use {tool!r}")

    def require(self, role, tool, actor_id=None, work_owner_id=None):
        decision = self.check(role, tool, actor_id, work_owner_id)
        if not decision.allowed:
            raise PermissionError(decision.reason)
        return decision
