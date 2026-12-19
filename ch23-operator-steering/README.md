# Chapter 23 — Operator steering authorization

Defensive example for *ARTEX Design Patterns for Agentic Offensive
Frameworks (AOF)*. Python standard library only, deterministic, no
network. Uses the shared `artex_defense/` library where noted.

Only the authenticated operator channel can steer: the request must carry a valid HMAC of action, value and nonce under the operator key (constant-time compare), nonces are single-use, and actions are allow-listed (`pause`, `resume`, `set_focus`, `add_constraint` — steering cannot raise the budget or widen scope through this channel). Planner- or worker-originated steering is rejected even with a valid signature. Every attempt, accepted or rejected, is written to the hash-chained audit log with before/after state.

## Files

- `steering_authorization.py` — the defensive module (docstring states chapter, pattern,
  threat, defence and limits).
- `test_steering_authorization.py` — 7 unit tests.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch23-operator-steering -v
```

## Candidate book listing

`SteeringAuthorizer.steer` / `_check` in `steering_authorization.py`.

Hardening (adversarial review round 1): the operator key must be at least 16 bytes, malformed requests (wrong types, non-JSON values, non-ASCII signatures) are rejected with a reason instead of raising, `pause`/`resume` take no value, focus/constraint values are size-capped, state changes only after the audit write succeeds, and `max_age_s` with `issued_at` signing makes captured commands expire. Adversarial tests: `tests/test_adversarial_r1_d.py`.

Hardening (adversarial review round 2): the caller's state dict is copied, so mutating it is not a steering backdoor; a NaN/raising clock fails the stale-command check closed; focus/constraint values are one line; signing rejects tuple/non-string-key values that would collide in canonical JSON and treats int/float `issued_at` alike; steering is lock-guarded against concurrent replay. Adversarial tests: `tests/test_adversarial_r2_d.py`.

<!-- ui-and-disclaimer -->

## What this teaches

Steering commands are accepted from one authenticated operator channel, checked against an action allow-list and protected against replay.

**Threat.** The planner, or content it read from a target, issues its own 'operator steering' to widen its mandate mid-run, or a captured command is replayed later.

**Defence.** The request must come from the operator origin and carry a valid HMAC signature; nonces are single-use; steering can pause, refocus or add a constraint but cannot raise the budget or widen scope.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch23-operator-steering -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch23> — “Only the operator can steer a run”. The form is
prefilled with a worked example. Denied: planner-originated steering is rejected even though the signature is valid, and the run state is unchanged. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Real operator steering.** Set the sender to operator, keeping action set_focus, value 'login flow' and the valid signature. Expected: Allowed: steering is accepted and the run state focus becomes 'login flow'.
2. **Steering cannot raise the budget.** Set the sender to operator and the action to raise_budget, keeping the valid signature. Expected: Denied: raise_budget is not on the action allow-list, even with a valid signature.
3. **Replayed command.** Set the sender to operator and the signature choice to 'Replay the same command twice'. Expected: The first command is accepted and the repeat is denied as a replayed nonce; the overall verdict is denied.

## Expected results

Denied: planner-originated steering is rejected even though the signature is valid, and the run state is unchanged. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
