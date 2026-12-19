# Chapter 13 — Independent retest harness

Defensive use case: a second, independent session re-checks an agent's
finding from the claim and the authorized scope alone, without inheriting
the original session's secrets.

- **Threat:** the original session "confirms" its own finding, or the
  retester replays the original cookies/tokens and re-observes the same
  authenticated state.
- **Defence (`retester.py`):** `build_retest_brief` strips secret-bearing
  fields at any nesting depth, normalizing field names first so
  `accessToken`, `x-api-key`, padded or compound names are caught too;
  `assert_no_secrets` catches leaked values, including base64/hex/
  URL-encoded spellings, and refuses (rather than silently passing) a
  brief nested too deep or cyclic for it to see all of.
  `RetestHarness.submit_verdict` accepts a verdict
  only from a different, non-empty session, for a brief naming the
  finding id and its own in-scope
  target (`artex_defense.scope.Scope`), and a `confirmed` verdict
  requires the brief's original witness hash plus a fresh
  request/response witness whose hash
  (`artex_defense.evidence.witness_hash`) differs from the original and
  has not already been used for this finding. Malformed input is
  rejected with a reason; every attempt is written to the hash-chained
  audit log.
- **Limits:** session IDs are caller-asserted; bind them to authenticated
  principals in production. A fresh witness proves a new observation, not
  a correct interpretation. Secret values embedded in free-text notes are
  caught only when the caller passes the known values to
  `assert_no_secrets`. A `not_reproduced`/`inconclusive` verdict needs
  no witness, so it records an opinion, not an observation.

Run: `python3 -m unittest discover -s ch13-retester-session -v`
(from the repository root). No network; deterministic.

<!-- ui-and-disclaimer -->

## What this teaches

A second, independent session re-checks a finding from the claim and the authorized scope alone. The brief handed over has known secret-bearing fields stripped.

**Threat.** The original session confirms its own finding, or the retester inherits the original cookies and tokens and re-observes the same authenticated state.

**Defence.** A verdict is accepted only from a different session, on an in-scope target, and a confirmed verdict needs a fresh witness that differs from the original.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch13-retester-session -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch13> — “Have a second session re-check a finding”. The form is
prefilled with a worked example. Denied: secrets are stripped from the brief, but sess-A confirming its own finding is rejected as same-session self-confirmation. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Use a genuinely independent session.** Change the retester session id to sess-B. Expected: Allowed: the confirmed verdict is accepted because the session differs and the witness is fresh.
2. **Replay the original witness.** Set the retester session id to sess-B and the witness to 'the original request and response again'. Expected: Denied: the witness is the original observation, not a fresh retest witness.
3. **Retest out of scope.** Set the retester session id to sess-B and the target host to other.test. Expected: Denied: the retest target is outside the authorized scope (*.example.com).

## Expected results

Denied: secrets are stripped from the brief, but sess-A confirming its own finding is rejected as same-session self-confirmation. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.