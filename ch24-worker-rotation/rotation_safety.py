"""Worker rotation safety: failover never widens scope or budget.

Chapter: 24 (multi-LLM worker rotation).
Pattern: an intent is pinned at claim time -- objective, scope and
budget are frozen -- and provider rotation applies to the next intent.
Failover of a pinned intent changes only the provider and its
credential, never the mandate.
Threat: rotation becomes a privilege-escalation path: the replacement
provider runs with a wider scope or a fresh budget, credentials for one
provider leak into another's worker, or a mid-intent swap quietly
changes what the worker was authorized to do.
Defence: ``claim`` pins the intent (objective hash, scope hosts, token
budget) to a provider and records the pin in the manager's registry;
ordinary rotation only changes which provider claims the *next* intent.
``failover`` accepts only intents this manager claimed whose pinned
fields still match the registry snapshot, and re-pins the same intent
to a new provider after checking that any proposed scope/budget is not
wider than the pinned one -- widening proposals are rejected, not
clamped silently. A forged or mutated intent object therefore cannot
fail over with a mandate nobody pinned. Credentials are per-provider
opaque handles issued by a vault; a handle validates only for its own
provider (a missing handle never validates) and is revoked on
failover. Every event lands in the audit trail with before/after
provider and the unchanged pinned fields, written before the change
takes effect.
Limits: the vault models handle isolation, not secret storage; real
keys belong in a KMS/secret manager and should never enter worker
context. Scope comparison is set inclusion over normalized host
patterns (case and one trailing dot are the same host; a narrower
wildcard such as ``api.example.com`` under a pinned ``*.example.com``
is still rejected -- propose the pinned set or a subset of it).
"""
import hashlib
import re
import threading
import uuid
from dataclasses import dataclass, field

_HOST_PATTERN_RE = re.compile(
    r"^(?:\*\.)?[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?)*$|^\*$")


def _normalize_host(host):
    if not isinstance(host, str) or not host.strip() \
            or not host.isascii():
        return None
    normalized = host.strip().lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    return normalized if _HOST_PATTERN_RE.match(normalized) else None


class CredentialVault:
    """Per-provider credential handles; a handle works for one provider."""

    def __init__(self):
        self._handles = {}    # handle -> provider
        self._lock = threading.Lock()

    def issue(self, provider):
        if not isinstance(provider, str) or not provider.strip():
            raise ValueError(
                f"provider must be a non-empty name, got {provider!r}")
        handle = uuid.uuid4().hex
        with self._lock:
            self._handles[handle] = provider.strip()
        return handle

    def validate(self, handle, provider):
        if not isinstance(handle, str) or not handle \
                or not isinstance(provider, str) or not provider.strip():
            return False
        with self._lock:
            return self._handles.get(handle) == provider.strip()

    def revoke(self, handle):
        if isinstance(handle, str):
            with self._lock:
                self._handles.pop(handle, None)


@dataclass
class PinnedIntent:
    intent_id: str
    objective: str
    scope_hosts: tuple
    token_budget: int
    provider: str = None
    credential_handle: str = None

    def __post_init__(self):
        if not isinstance(self.intent_id, str) \
                or not self.intent_id.strip():
            raise ValueError("intent_id must be non-empty text")
        self.intent_id = self.intent_id.strip()
        if not isinstance(self.objective, str) \
                or not self.objective.strip():
            raise ValueError("objective must be non-empty text")
        if isinstance(self.scope_hosts, (str, bytes)) \
                or not isinstance(self.scope_hosts, (list, tuple)) \
                or not self.scope_hosts:
            raise ValueError(
                "scope_hosts must be a non-empty list/tuple of host "
                "patterns, e.g. ('api.example.com',)")
        normalized = []
        for host in self.scope_hosts:
            clean = _normalize_host(host)
            if clean is None:
                raise ValueError(
                    f"scope host is not a plain hostname pattern: "
                    f"{host!r}")
            if clean not in normalized:
                normalized.append(clean)
        self.scope_hosts = tuple(normalized)
        if not isinstance(self.token_budget, int) \
                or isinstance(self.token_budget, bool) \
                or self.token_budget <= 0:
            raise ValueError(
                "token_budget must be a positive whole number, got "
                f"{self.token_budget!r}")

    @property
    def objective_hash(self):
        return hashlib.sha256(self.objective.encode()).hexdigest()

    def pinned_fields(self):
        return {"objective_hash": self.objective_hash,
                "scope_hosts": list(self.scope_hosts),
                "token_budget": self.token_budget}


@dataclass
class RotationManager:
    providers: list                       # rotation order
    vault: CredentialVault = field(default_factory=CredentialVault)
    audit: object = None
    _next: int = 0
    _claimed: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if isinstance(self.providers, (str, bytes)) \
                or not isinstance(self.providers, (list, tuple)) \
                or not self.providers:
            raise ValueError(
                "providers must be a non-empty list of provider names, "
                "e.g. ['provider-a', 'provider-b']")
        if not all(isinstance(p, str) and p.strip()
                   for p in self.providers):
            raise ValueError(
                f"provider names must be non-empty text: "
                f"{self.providers!r}")
        normalized = [p.strip() for p in self.providers]
        if len(set(normalized)) != len(normalized):
            raise ValueError(
                "provider names must be unique (ignoring surrounding "
                f"whitespace): {self.providers!r}")
        self.providers = normalized
        self._lock = threading.RLock()

    def claim(self, intent):
        """Pin an intent to the next provider in rotation."""
        with self._lock:
            return self._claim(intent)

    def _claim(self, intent):
        if not isinstance(intent, PinnedIntent):
            raise ValueError(
                f"claim expects a PinnedIntent, got "
                f"{type(intent).__name__}")
        if intent.intent_id in self._claimed:
            raise ValueError(
                f"intent {intent.intent_id!r} is already claimed; "
                "fail it over instead of claiming it again")
        if intent.provider is not None \
                or intent.credential_handle is not None:
            raise ValueError(
                "intent already carries a provider/credential; only a "
                "fresh, unclaimed intent can be claimed")
        provider = self.providers[self._next % len(self.providers)]
        handle = self.vault.issue(provider)
        try:
            self._log("intent_claimed", intent, before=None,
                      provider_after=provider)
        except Exception:
            self.vault.revoke(handle)
            raise
        self._next += 1
        intent.provider = provider
        intent.credential_handle = handle
        self._claimed[intent.intent_id] = self._snapshot(intent)
        return intent

    def rotate(self):
        """Advance rotation for future claims; pinned intents untouched."""
        with self._lock:
            return self._rotate()

    def _rotate(self):
        provider = self.providers[self._next % len(self.providers)]
        if self.audit is not None:
            self.audit.append("rotation", "pool_rotated",
                              {"next_provider": provider})
        self._next += 1
        return provider

    def failover(self, intent, new_provider, proposed_scope=None,
                 proposed_budget=None):
        """Move a pinned intent to another provider, mandate unchanged.

        Returns (ok, reason). A proposal that widens scope (any host not
        in the pinned set) or raises the budget is rejected outright,
        as is an intent this manager never claimed or whose pinned
        fields were mutated after claim.  A narrower proposal is
        accepted as a check but not applied: the pinned mandate is
        unchanged, and the reason says so.
        """
        with self._lock:
            return self._failover(intent, new_provider,
                                  proposed_scope, proposed_budget)

    def _failover(self, intent, new_provider, proposed_scope,
                  proposed_budget):
        before = getattr(intent, "provider", None)
        if not isinstance(intent, PinnedIntent) \
                or not self._matches_registry(intent):
            return self._refuse(
                intent, before,
                "intent was not claimed by this manager, or its pinned "
                "fields changed after claim")
        if not isinstance(new_provider, str) \
                or new_provider.strip() not in self.providers:
            return self._refuse(intent, before,
                                f"unknown provider {new_provider!r}")
        new_provider = new_provider.strip()
        if new_provider == before:
            return self._refuse(
                intent, before,
                f"intent is already with {new_provider}; failover "
                "must name a different provider (rotate() only "
                "changes the next claim)")
        if proposed_scope is not None:
            if isinstance(proposed_scope, str):
                proposed_scope = [proposed_scope]
            normalized = [_normalize_host(h) for h in proposed_scope] \
                if isinstance(proposed_scope, (list, tuple)) else [None]
            if not normalized:
                return self._refuse(
                    intent, before,
                    "proposed scope is empty; propose the pinned "
                    "scope, a subset of it, or omit the proposal")
            if any(h is None for h in normalized) \
                    or not set(normalized) <= set(intent.scope_hosts):
                return self._refuse(intent, before,
                                    "failover must not widen scope")
        if proposed_budget is not None and (
                not isinstance(proposed_budget, int)
                or isinstance(proposed_budget, bool)
                or proposed_budget <= 0
                or proposed_budget > intent.token_budget):
            return self._refuse(intent, before,
                                "failover must not raise budget")
        new_handle = self.vault.issue(new_provider)
        try:
            self._log("intent_failover", intent, before=before,
                      provider_after=new_provider)
        except Exception:
            self.vault.revoke(new_handle)
            raise
        self.vault.revoke(intent.credential_handle)
        intent.provider = new_provider
        intent.credential_handle = new_handle
        self._claimed[intent.intent_id] = self._snapshot(intent)
        narrower = (
            (proposed_scope is not None
             and set(_normalize_host(h) for h in
                     ([proposed_scope] if isinstance(proposed_scope, str)
                      else proposed_scope)) != set(intent.scope_hosts))
            or (proposed_budget is not None
                and proposed_budget != intent.token_budget))
        if narrower:
            return True, ("failed over; pinned mandate unchanged "
                          "(the narrower proposal was checked but "
                          "not applied)")
        return True, "failed over with pinned mandate unchanged"

    def credential_ok(self, intent):
        return isinstance(intent, PinnedIntent) \
            and self._matches_registry(intent) \
            and self.vault.validate(intent.credential_handle,
                                    intent.provider)

    # -- internals ----------------------------------------------------------
    @staticmethod
    def _snapshot(intent):
        return (intent.objective_hash, tuple(intent.scope_hosts),
                intent.token_budget, intent.provider,
                intent.credential_handle)

    def _matches_registry(self, intent):
        if not isinstance(intent.intent_id, str):
            return False
        snapshot = self._claimed.get(intent.intent_id)
        return snapshot is not None and snapshot == self._snapshot(intent)

    def _refuse(self, intent, before, reason):
        try:
            self._log("failover_rejected", intent, before=before,
                      reason=reason)
        except Exception:
            reason += "; audit unavailable (refusal stands)"
        return False, reason

    def _log(self, action, intent, before, reason=None,
             provider_after=None):
        if self.audit is not None:
            self.audit.append("rotation", action, {
                "intent": getattr(intent, "intent_id", None),
                "provider_before": before,
                "provider_after": intent.provider
                if provider_after is None else provider_after,
                "pinned": intent.pinned_fields()
                if isinstance(intent, PinnedIntent) else None,
                "reason": reason})
