# Chapter 19 — Run budgets: budget enforcer

Defensive example for *ARTEX Design Patterns for Agentic Offensive
Frameworks (AOF)*. Python standard library only, deterministic, no
network. Uses the shared `artex_defense/` library where noted.

Token, wall-clock and request budgets enforced together. Admission reserves an estimate (it does not spend); settlement charges the actual cost in full, including overspend. A wrap-up reserve is fenced off from ordinary work so forced wrap-up always has tokens left, and `wrap_up()` returns the conclusions recorded so far rather than discarding them.

The load-bearing case is the book's `seedBudget` finding: when restored spend cannot be read, this enforcer fails closed — unknown spend denies admission instead of reading as zero — and it stays closed if the store dies mid-run (`FailingBudgetStore` and the dies-on-save test prove both).

## Files

- `budget_enforcer.py` — the defensive module (docstring states chapter, pattern,
  threat, defence and limits).
- `test_budget_enforcer.py` — 10 unit tests.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch19-run-budgets -v
```

## Candidate book listing

`BudgetEnforcer.admit` / `settle` / `wrap_up` (the fail-closed `__post_init__` load path is the point of the chapter) in `budget_enforcer.py`.

Hardening (adversarial review round 1): amounts must be non-negative whole numbers — a negative or NaN settlement is denied and the reservation kept, so settlement cannot mint budget; a corrupt or partial restored ledger fails closed like an unreadable one; any store error (not just `BudgetStoreUnavailable`) fails closed; admission/settlement are lock-guarded against concurrent over-reservation. Adversarial tests: `tests/test_adversarial_r1_d.py`.

Hardening (adversarial review round 2): reservations are persisted with the spent totals and reloaded before admission/settlement, so two enforcers sharing one store cannot reserve the same budget twice and a restart keeps live holds; zero-cost work is denied when no ordinary budget remains; a NaN/raising clock fails closed; an audit failure at settlement keeps the reservation for retry, and a denial is always returned as a decision. Adversarial tests: `tests/test_adversarial_r2_d.py`.

<!-- ui-and-disclaimer -->

## What this teaches

Admission reserves an estimate before work starts, settlement charges the actual cost, and a wrap-up reserve is fenced off so conclusions can always be written out.

**Threat.** A runaway agent burns tokens without limit, or the budget ledger fails to load and the run proceeds unmetered because unknown spend reads as zero.

**Defence.** Token, time and request budgets checked together; ordinary work cannot reserve into the wrap-up reserve; an unavailable budget store denies admission instead of assuming zero spend.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch19-run-budgets -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch19> — “Enforce token budgets and fail closed”. The form is
prefilled with a worked example. Denied: 9000 estimated tokens would breach the 2000-token wrap-up reserve, and the wrap-up report still preserves the recorded conclusion. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Work that fits.** Set Estimated tokens to 7000, keeping the limit 10000 and reserve 2000. Expected: Allowed: 7000 is reserved, settled at 7000, and 3000 tokens remain.
2. **Exactly at the fence.** Set Estimated tokens to 8000. Expected: Allowed: 8000 uses everything except the 2000-token wrap-up reserve, which stays intact.
3. **Store unavailable.** Choose 'Budget store unavailable' and set Estimated tokens to 100. Expected: Denied: admission fails closed because restored spend is unknown, even for a small estimate; the recorded conclusion is still preserved.

## Expected results

Denied: 9000 estimated tokens would breach the 2000-token wrap-up reserve, and the wrap-up report still preserves the recorded conclusion. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
