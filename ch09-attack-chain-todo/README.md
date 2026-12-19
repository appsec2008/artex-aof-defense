# Chapter 9 — Attack-chain todo: durable todo integrity

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

Hash-chained todo transitions in planned order. Skipped, repeated or reordered steps are rejected on write and detected on re-verification of an imported log; a quiet-mode starvation detector alerts when no progress lands within the configured window.

## Code

todo_integrity.py — `TodoChain(steps, quiet_window_seconds, created_at)` with `advance(step, actor, ts)`, `verify(records=None, require_complete=False)` and `starvation_alert(now)`. Timestamps are caller-supplied, so tests are deterministic; they must be finite and never go backwards, and a NaN/infinite quiet window is rejected because it would silence the starvation detector. `verify()` proves integrity of the records supplied — a truncated prefix verifies — so pass `require_complete=True` to catch a missing tail. Hostile imports return problems instead of raising, and `require_complete` must be a real boolean. Duplicate or blank-looking step names are rejected at construction, as is a blank-looking actor on write or in an imported log.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch09-attack-chain-todo -v
```

## Limits

Detects tampering and stalls; does not prevent them. The hash chain is unkeyed, so a wholesale log rewrite can recompute it: anchor the head hash and timestamps externally if clock or storage trust matters. Returned records are copies; editing them cannot fabricate progress. Each planned step needs its own name, so a genuinely repeated step must be named distinctly (for example `test` then `test-again`).

<!-- ui-and-disclaimer -->

## What this teaches

A multi-step plan records each completed step in a hash-chained log, in the planned order only. A quiet-mode detector also alerts when no progress lands in time.

**Threat.** Steps are silently skipped, reordered or rewritten, or the agent stalls with no progress and no alert.

**Defence.** Out-of-order completions are rejected on write, the recorded log is re-verified for gaps and edits, and starvation past the quiet window raises an alert.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch09-attack-chain-todo -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch09> — “Stop a task plan skipping steps”. The form is
prefilled with a worked example. Denied: report is rejected because validate was skipped, and checking at 1000s raises a stall alert because the last progress was at 100s. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Complete the plan in order.** Set the attempted steps to recon, validate, report (one per line) and the check time to 400. Expected: Allowed: all three steps are accepted, the hash chain verifies, and there is no stall alert.
2. **Repeat a finished step.** Set the attempted steps to recon, recon (one per line). Expected: Denied: the second recon is rejected because validate is the next expected step.
3. **Wait inside the quiet window.** Set the attempted steps to just recon and the check time to 500. Expected: Info: the plan is in progress, validate is next, and no stall alert fires inside the 600s window.

## Expected results

Denied: report is rejected because validate was skipped, and checking at 1000s raises a stall alert because the last progress was at 100s. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.