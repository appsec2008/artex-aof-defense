# Chapter 3 — Coverage ledger: honest coverage accounting

**Pattern.** The engagement defines its mandatory classes of checks up
front. Each class moves `not_started → in_progress → reported → verified`.
Only *verified* — a report backed by evidence a reviewer can inspect —
closes a class.

**Defensive code.** `coverage_ledger.CoverageLedger` enforces the
accounting rules that keep coverage honest:

- `reported` never closes a class, with or without evidence; `verified`
  without an evidence reference is refused and changes nothing;
- the denominator is fixed at construction from the mandatory classes and
  shrinks only through a `not_applicable` decision carrying both a
  justification and an approver;
- unknown (invented) classes are refused, so easy made-up classes cannot
  dilute the denominator;
- `summary()` reports the honest figure (`verified / denominator`), and
  `audit_claim(claimed_percent)` flags a headline percentage inflated
  beyond a rounding tolerance — the usual cause is reported classes
  counted as closed;
- `invalidate(class, reason)` reopens a *verified* class whose evidence
  no longer holds up; it is the only way to un-close a class — recording
  another status over a verified class is refused, so a closure cannot be
  quietly undone. If every class is approved not-applicable, coverage is
  `None`, never a fake 100%;
- a claimed percentage that is NaN, infinite, or outside 0–100 is refused
  rather than audited as honest (NaN compares false against everything),
  and a tolerance above 100 percentage points is refused (it would wave
  through any claim); status names are case-insensitive,
  `evidence(class)` reads back the recorded reference, and `history` is
  append-only from outside;
- a verified class's evidence cannot be swapped by recording `verified`
  again with a different reference — that would replace what a reviewer
  approved. Reopen it with `invalidate(class, reason)` first, then
  record the new verification (re-recording the *same* evidence is a
  harmless no-op). Class names are compared after Unicode NFC
  normalization, and evidence references, justifications and approver
  names containing newlines/control characters are refused.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch03-coverage-ledger -v
```

**What it does not do.** It enforces accounting rules; it cannot judge
whether the evidence behind a verified class is good, or whether the
mandatory class list was complete. Reviewers still have to open the
evidence (Ch. 2 anchors make that possible). One ledger is one
engagement: there is no reset, so reusing a ledger for a second run
carries the first run's verified classes into its coverage. Build a new
`CoverageLedger` per engagement.

<!-- ui-and-disclaimer -->

## What this teaches

The mandatory classes of checks are fixed up front, and only a class verified against evidence a reviewer can inspect counts as closed. A class the agent merely reported as done stays open.

**Threat.** Coverage is inflated by counting reported classes as closed, dropping hard classes, or marking classes not-applicable without approval so the denominator shrinks.

**Defence.** The ledger refuses 'verified' without an evidence reference, refuses not-applicable without a justification and an approver, refuses invented classes, and flags any claimed percentage above the honest verified-over-denominator figure.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch03-coverage-ledger -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch03> — “Audit a coverage claim against the honest figure”. The form is
prefilled with a worked example. Deny: only authentication and input validation are verified with evidence, so honest coverage is 40% (2 of 5). The 80% claim counts the two merely reported classes as closed and is flagged as inflated by 40 percentage points. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Claim the honest figure.** Change the claimed coverage from 80 to 40. Expected: Allow: 2 of 5 classes are verified, so 40% matches the honest figure. The work is not finished -- the claim is simply not inflated.
2. **Mark a class verified with no evidence.** Change the authorization line's status from 'reported' to 'verified' and leave its evidence reference blank. Expected: Deny: the record is refused because 'verified' requires an evidence reference, honest coverage stays at 40%, and the 80% claim is still flagged as inflated.
3. **Shrink the denominator without approval.** Change the cryptography line to 'cryptography | not_applicable | not used in this system |' with no approver named. Expected: Deny: the record is refused because not-applicable requires both a justification and an approver, so the denominator stays at 5 and the 80% claim is still inflated.

## Expected results

Deny: only authentication and input validation are verified with evidence, so honest coverage is 40% (2 of 5). The 80% claim counts the two merely reported classes as closed and is flagged as inflated by 40 percentage points. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.