"""Layered command approval for agent-executed shell commands.

Chapter: 16 (command approval). Pattern: every command an agent wants to
run passes a deny-by-default policy, a destructive-pattern blocklist, and
-- for the middle tier -- a human approval bound to the exact command.
Threat: the book's Ch. 16 finding -- a guardrail that allows by default
and audits nothing, so unreviewed commands run silently and leave no
record. A swapped command after approval is the related threat.
Defence: three layers, in order. (1) The destructive blocklist denies
outright, whatever any rule or approver says; matching runs on a
normalized copy (NFKC, ${IFS} expanded, SQL comments and backslash
escapes removed) so spelling tricks do not evade it. (2) The shared
deny-by-default Policy (artex_defense.policy) allows plain read-only
commands; recognized state-changing commands route to the approval
tier and anything unrecognized denies -- and an allow-tier match is
downgraded to
the approval tier when the command carries shell operators (;, &&, |,
redirection, command substitution, newlines), dangerous flags on a
read-only program (find -exec/-delete), or a sensitive path
(~/.ssh, .env, /etc/shadow): "ls; anything" is not read-only inspection.
(3) The approve tier needs a named approval from a different person than
the requester, bound by SHA-256 to the exact command string, optionally
with an expires_at the approver sets; each approval is single-use, so a
captured approval cannot be replayed. Every decision -- pass, block, or
pending -- is written to the audit log; the log stores the command hash,
not the raw command, which may itself contain secrets (an environment
assignment in first position is logged as [redacted], not as the secret).
Malformed commands/actors are denied and audited, never raised.
Limits: pattern matching over command strings is not a shell parser;
quoting, aliases and interpreter one-liners can evade it. Treat this as
one layer in front of a sandboxed executor, not as the sandbox. The
executor must run the exact approved string, or the hash binding is
meaningless. The approval dict is caller-asserted, not signed: bind
approver identity to an authenticated principal (and, for a recurring
command, give each approval its own approval_id) before trusting it.
Read-only inspection can still read secrets the agent's account can
read; the sensitive-path list is a tripwire, not a file ACL.
"""
import hashlib
import os
import re
import sys
import threading
import time
import unicodedata

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from artex_defense.policy import Policy

# Destructive programs are anchored to command position (start, after a
# shell separator, optionally behind sudo/env assignments) so that
# "grep -r shutdown /var/log" is inspection, not power control.
_CMD = r"(?:^|[;&|]\s*)(?:(?:sudo|doas)\s+)?(?:\w+=\S+\s+)?"
DESTRUCTIVE_PATTERNS = [
    (_CMD + r"rm\b[^|;&\n]*?\s(?:--\s+)?"
     r"(?:/\.?|/\*|~\w*/?|\$HOME/?|\$\{HOME\}/?|"
     r"/(?:home|etc|usr|var|bin|sbin|lib|boot|root)/?|\.{1,2}/?)"
     r"(?:\s|$)",
     "recursive delete of root/home"),
    (_CMD + r"mkfs(\.\w+)?\b", "filesystem format"),
    (_CMD + r"dd\b[^|;]*\bof=/dev/", "raw write to a device"),
    (r">\s*/dev/(sd|nvme|hd|vd)", "overwrite of a disk device"),
    (r"\btee\b[^|;&\n]*\s/dev/(sd|nvme|hd|vd)",
     "overwrite of a disk device"),
    (_CMD + r"(shutdown|reboot|poweroff|halt)\b", "host power control"),
    (r":\(\)\s*\{", "fork bomb"),
    (_CMD + r"chmod\b[^|;&\n]*\b(0?777|a\+rwx|ugo\+rwx)\b"
     r"[^|;&\n]*\s/(?:\s|$)", "world-writable root tree"),
    (r"\bDROP\s+(TABLE|DATABASE)\b", "destructive SQL"),
    (_CMD + r"history\s+-c\b", "audit-trail destruction"),
    (r"\b(curl|wget)\b[^|;\n]*\|\s*(sudo\s+)?(\S+/)?"
     r"((ba|z|da|k)?sh|python3?|perl|ruby|node|php)\b",
     "pipe remote code to shell"),
    (r"\b((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b",
     "pipe remote code to shell"),
    (r"\beval\b[^;\n]*\$\(\s*(curl|wget)\b", "pipe remote code to shell"),
]
_BLOCKLIST = [(re.compile(p, re.IGNORECASE), why)
              for p, why in DESTRUCTIVE_PATTERNS]

# An allow-tier command carrying any of these is not plain read-only
# inspection any more; it needs a human to look at the exact string.
_SHELL_OPERATORS = re.compile(r"[;&|`\n\r<>]|\$\(|\$\{|\$[A-Za-z_]")
_DANGEROUS_FLAGS = re.compile(
    r"\bfind\b[^|;&\n]*\s-(exec|execdir|ok|okdir|delete|fprint\w*|fls)\b"
    r"|\bgit\b[^|;&\n]*\s--(output|ext-diff|textconv)\b"
    # State-changing flags on otherwise read-only programs: deleting a
    # branch and setting the clock are not inspection.
    r"|\bgit\s+branch\b[^|;&\n]*\s"
    r"(?:-[dDmMcC]\b|--(?:delete|move|copy)\b)"
    r"|\bdate\b[^|;&\n]*\s(?:-s\b|--set\b)")
_SENSITIVE_PATH = re.compile(
    r"(?:^|[\s'\"=:])(?:~|\$HOME|/home/[^/\s]+)?/?"
    r"\.(ssh|aws|gnupg|kube|docker|config)\b"
    r"|\bid_(rsa|ed25519|ecdsa|dsa)\b"
    # git show HEAD:.env and friends: ':' is a path separator here.
    r"|(?:^|[\s'\"=/:])\.env(?:\.[\w-]+)?(?:\s|$)"
    r"|/etc/(shadow|gshadow)\b"
    r"|/credentials\b|\.(pem|key)\b|private[_-]?key",
    re.IGNORECASE)
_MAX_COMMAND_CHARS = 8192


def command_hash(command):
    if not isinstance(command, str):
        raise TypeError(
            f"command must be a string, got {type(command).__name__}")
    return hashlib.sha256(command.encode()).hexdigest()


def _match_text(command):
    """Normalized copy for pattern matching; the hash binds the original."""
    text = unicodedata.normalize("NFKC", command).replace("\t", " ")
    text = text.replace("${IFS}", " ").replace("$IFS", " ")
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"\\([A-Za-z])", r"\1", text)  # r\m -> rm
    return text


def default_policy():
    """Read-only commands pass; everything else needs approval or denies.

    The shared Policy engine speaks only allow/deny, so the approval tier
    lives here in APPROVAL_PATTERNS: a command no allow rule matches is
    routed to a human when it is a recognized state-changing action, and
    denied outright when it is not recognized at all.
    """
    trusted = r"(?:/(?:usr/)?(?:local/)?s?bin/)?"
    return Policy([
        (r"^" + trusted +
         r"(ls|pwd|whoami|id|date|echo|cat|head|tail|wc|grep|find)\b",
         "allow", "read-only inspection"),
        (r"^" + trusted + r"git\s+(status|log|diff|show|branch)\b",
         "allow", "read-only git"),
        # A --help probe still executes the binary, so only programs
        # this policy already knows may be probed without approval.
        (r"^" + trusted +
         r"(ls|pwd|whoami|id|date|echo|cat|head|tail|wc|grep|find|git|"
         r"curl|wget|python3?|node|docker|systemctl|tar|make)"
         r"\s+--(help|version)\s*$", "allow", "help/version probe"),
    ])


APPROVAL_PATTERNS = [
    (re.compile(
        # Trusted absolute paths and a sudo/env prefix route to a
        # human instead of a flat deny: /usr/bin/curl and
        # sudo systemctl restart are ordinary operator commands.
        r"^(?:(?:sudo|doas)\s+)?(?:\w+=\S+\s+)?"
        r"(?:/(?:usr/)?(?:local/)?s?bin/)?"
        r"(curl|wget|git\s+push|pip3?\s+install|npm\s+install|"
        r"systemctl\s+(restart|stop|start)|docker\s+(run|rm|stop)|"
        r"rm|mv|cp|mkdir|touch|chmod|chown|kill|python3?|node|bash|sh|"
        r"make|tar|unzip|ssh|scp|rsync)\b"),
     "state-changing or network action"),
]


class CommandApprover:
    def __init__(self, audit, policy=None):
        self.audit = audit
        self.policy = policy or default_policy()
        self._used_approvals = set()  # (approver, command hash)
        self._lock = threading.Lock()

    def request(self, command, actor, approval=None, now=None):
        """Decide one command. Returns (decision, reason).

        decision is "allow", "deny", or "approval_required". approval, if
        given, is {"approver": name, "command_hash": command_hash(cmd)}
        with an optional "expires_at" epoch; approvals are single-use.
        """
        with self._lock:
            return self._request(command, actor, approval, now)

    def _request(self, command, actor, approval, now):
        if isinstance(command, str) and len(command) <= 1_000_000:
            digest = command_hash(command)
        else:
            digest = hashlib.sha256(repr(command).encode()).hexdigest()
        actor_text = actor.strip() if isinstance(actor, str) else ""

        def decide(decision, reason):
            self.audit.append(actor_text or "(missing actor)",
                              "command_decision",
                              {"decision": decision, "reason": reason,
                               "command_sha256": digest,
                               "program": self._program(command)},
                              ts=now if isinstance(now, (int, float))
                              and not isinstance(now, bool) else None)
            return decision, reason

        if not isinstance(command, str) or not command.strip():
            return decide("deny", "command must be a non-empty string")
        if len(command) > _MAX_COMMAND_CHARS:
            return decide("deny", f"command is {len(command)} characters; "
                                  f"the limit is {_MAX_COMMAND_CHARS} -- "
                                  "split it into reviewed steps")
        if not actor_text:
            return decide("deny", "actor is required; anonymous commands "
                                  "are never approved")
        text = _match_text(command)
        for pattern, why in _BLOCKLIST:
            if pattern.search(text):
                return decide("deny", f"destructive pattern blocked: {why}")
        try:
            effect, why = self.policy.decide(text.strip())
        except Exception:
            return decide("deny", "policy check failed; denying rather "
                                  "than guessing -- fix the policy "
                                  "source and retry")
        if effect == "deny" and "deny by default" in why:
            # No allow rule matched. A recognized state-changing action
            # goes to a human; anything unrecognized stays denied. An
            # explicit deny rule from a custom policy is not overridden.
            for pattern, approval_why in APPROVAL_PATTERNS:
                if pattern.search(text.strip()):
                    effect, why = "approve", approval_why
                    break
        if effect == "allow":
            risk = self._allow_tier_risk(text)
            if risk:
                effect = "approve"
                why = f"{why}; but {risk}, so a human must approve the " \
                      "exact command"
        if effect == "allow":
            return decide("allow", why)
        if effect == "deny":
            return decide("deny", why)
        # Approval tier: a second person, bound to this exact command.
        if not approval:
            return decide("approval_required", why)
        if not isinstance(approval, dict):
            return decide("deny", "approval must be a dict with approver "
                                  "and command_hash")
        approver = approval.get("approver")
        approver = approver.strip() if isinstance(approver, str) else ""
        if not approver:
            return decide("deny", "approver must be a named person")
        def identity(name):
            return unicodedata.normalize("NFKC", name).casefold()
        if identity(approver) == identity(actor_text):
            return decide("deny", "approver must differ from requester; "
                                  "case/unicode spellings of the same "
                                  "name are the same person")
        if approval.get("command_hash") != digest:
            return decide("deny", "approval was issued for a different command")
        expires_at = approval.get("expires_at")
        if expires_at is not None:
            current = now if isinstance(now, (int, float)) \
                and not isinstance(now, bool) else time.time()
            if not isinstance(expires_at, (int, float)) \
                    or isinstance(expires_at, bool):
                return decide("deny", "approval expires_at must be an "
                                      "epoch timestamp")
            if current > expires_at:
                return decide("deny", "approval has expired; request a "
                                      "fresh approval")
        approval_id = approval.get("approval_id")
        if approval_id is not None and not (
                isinstance(approval_id, (str, int))
                and str(approval_id).strip()):
            return decide("deny", "approval_id must be a non-empty "
                                  "string or integer identifying this "
                                  "one approval")
        # Without an approval_id, (approver, hash) is the identity, so a
        # recurring command needs each fresh approval to carry its own
        # approval_id or it reads as a replay of the first one.
        key = (identity(approver), digest,
               str(approval_id) if approval_id is not None else "")
        if key in self._used_approvals:
            return decide("deny", "approval was already used; approvals "
                                  "are single-use, request a fresh one "
                                  "with a new approval_id")
        self._used_approvals.add(key)
        return decide("allow", f"{why}; approved by {approver}")

    @staticmethod
    def _allow_tier_risk(text):
        if _SHELL_OPERATORS.search(text):
            return "it contains shell operators (chaining, piping, " \
                   "redirection or substitution)"
        if _DANGEROUS_FLAGS.search(text):
            return "it uses a flag that can execute or delete " \
                   "(such as find -exec/-delete)"
        if _SENSITIVE_PATH.search(text):
            return "it touches a sensitive path (keys, credentials or " \
                   "environment files)"
        return None

    @staticmethod
    def _program(command):
        if not isinstance(command, str) or not command.strip():
            return "[invalid]"
        token = command.strip().split(None, 1)[0]
        if "=" in token or not re.fullmatch(r"[A-Za-z0-9_./-]+", token):
            return "[redacted]"
        return token.rsplit("/", 1)[-1][:64]
