# Chapter 24 — Worker rotation safety

Defensive example for *ARTEX Design Patterns for Agentic Offensive
Frameworks (AOF)*. Python standard library only, deterministic, no
network. Uses the shared `artex_defense/` library where noted.

An intent is pinned at claim time — objective hash, scope hosts and token budget are frozen — and ordinary pool rotation changes only which provider claims the next intent. Failover of a pinned intent changes provider and credential only: a proposal that widens scope or raises the budget is rejected outright, not silently clamped. Credentials are per-provider opaque handles that validate only for their own provider and are revoked on failover. The audit trail records before/after provider with the unchanged pinned fields.

## Files

- `rotation_safety.py` — the defensive module (docstring states chapter, pattern,
  threat, defence and limits).
- `test_rotation_safety.py` — 7 unit tests.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch24-worker-rotation -v
```

## Candidate book listing

`RotationManager.failover` with `PinnedIntent.pinned_fields` in `rotation_safety.py`.

Hardening (adversarial review round 1): the manager keeps a registry of claimed intents — a forged, unclaimed or post-claim-mutated intent cannot fail over; re-claiming an intent is refused; a missing credential handle never validates; proposed scope/budget are type-checked and normalized (case/trailing dot are the same host). Adversarial tests: `tests/test_adversarial_r1_d.py`.

Hardening (adversarial review round 2): a narrower failover proposal is checked but not applied, and the reason says so; an empty proposed scope and failover to the same provider are refused; provider/intent names are normalized before duplicate checks; claim/rotate/failover are lock-guarded; a refusal is returned even if audit is down. Adversarial tests: `tests/test_adversarial_r2_d.py`.

<!-- ui-and-disclaimer -->

## What this teaches

An intent is pinned at claim time — objective, scope hosts and token budget frozen — and rotation changes only which provider claims the next intent.

**Threat.** Rotation becomes a privilege-escalation path: the replacement provider runs with a wider scope or a fresh budget, or credentials leak between providers.

**Defence.** Failover changes provider and credential only; a proposal that widens scope or raises the budget is rejected outright, and the old provider's credential handle is revoked.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch24-worker-rotation -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch24> — “Failover must not widen scope or budget”. The form is
prefilled with a worked example. Denied: the proposed scope adds evil.test, so failover is rejected and the intent stays with provider-a on the pinned mandate. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Clean failover.** Set the proposed scope to api.example.com, login.example.com (remove evil.test), keeping budget 5000 and provider-b. Expected: Allowed: the intent moves to provider-b with scope and budget unchanged, and provider-a's credential no longer validates.
2. **Budget raise attempt.** Use the clean scope above but set the proposed budget to 9000. Expected: Denied: failover must not raise the budget; provider and pinned fields stay unchanged.
3. **Unknown provider.** Use the clean scope and budget 5000, but fail over to unknown-provider. Expected: Denied: the provider is not in the rotation pool, so nothing changes.

## Expected results

Denied: the proposed scope adds evil.test, so failover is rejected and the intent stays with provider-a on the pinned mandate. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
