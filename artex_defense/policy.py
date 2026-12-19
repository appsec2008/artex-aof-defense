"""Deny-by-default rule policy for agent actions.

Chapter: shared (used by Ch. 7, 16). Threat: default-allow guardrails let
unreviewed actions run silently (the book's Ch. 16 finding). Defence:
explicit rules, first match wins, no match means deny with an audit-ready
reason. Rule effects are validated at construction (a typo such as
``alow`` raises instead of reaching a caller that might treat
"not deny" as allow), and an action containing newlines or control
characters is denied outright, so ``GET /`` cannot smuggle a second
command past an anchored allow rule. Limits: rule quality is the
operator's responsibility -- patterns are searched, not full-matched,
so anchor them (``^GET ``) and avoid catastrophic-backtracking shapes;
this engine only makes the default safe and the decision explainable.
"""
import re

_EFFECTS = ("allow", "deny")
_MAX_ACTION = 8192


class Policy:
    def __init__(self, rules=()):
        if isinstance(rules, (str, bytes)):
            raise ValueError(
                "rules must be a list of (pattern, effect, reason) "
                "tuples, not one string")
        self.rules = []
        for rule in rules:
            try:
                pattern, effect, why = rule
            except (TypeError, ValueError):
                raise ValueError(
                    "each rule must be a (pattern, effect, reason) "
                    f"tuple: {rule!r}") from None
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(f"rule pattern must be text: {pattern!r}")
            if not isinstance(effect, str) \
                    or effect.strip().lower() not in _EFFECTS:
                raise ValueError(
                    f"rule effect must be 'allow' or 'deny': {effect!r}")
            if not isinstance(why, str):
                raise ValueError(f"rule reason must be text: {why!r}")
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"rule pattern {pattern!r} is not a valid "
                    f"regular expression: {exc}") from None
            self.rules.append(
                (compiled, effect.strip().lower(), why))

    def decide(self, action: str):
        if not isinstance(action, str) or not action.strip():
            return "deny", "action is empty or not text; deny by default"
        if len(action) > _MAX_ACTION:
            return "deny", "action too long; deny by default"
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f
               or ch in "\u0085\u2028\u2029" for ch in action):
            return ("deny", "action contains control characters or "
                            "newlines; deny by default")
        for pattern, effect, why in self.rules:
            if pattern.search(action):
                return effect, why
        return "deny", "no rule matched; deny by default"
