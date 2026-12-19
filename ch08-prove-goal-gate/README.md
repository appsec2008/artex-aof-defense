# Chapter 8 — Prove-the-goal gate: completion gate

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

A task closes only on evidence, not assertion. Fact criteria need hashed evidence from independent witnesses; self-declared `operator_input` never satisfies a fact gate. An attestation criterion accepts a person's `operator_input`/`self_declared` attestation — never an `agent_claim` — and `Criterion(..., attester="op1")` binds it to one named person. Distinct witnesses count once each, including spelling variants (`w1`, ` W1 `). An empty gate, a zero-witness fact criterion and duplicate criterion names (including case/whitespace variants) are rejected: each used to close vacuously. Settings that would silently do nothing are rejected too: `attester=` on a fact criterion, and `min_witnesses` above 1 on an attestation criterion. A blank-looking (zero-width-only) witness or submitter id is rejected, and evidence addressed to an unknown criterion name is named in `unmet` instead of vanishing.

## Code

completion_gate.py — `CompletionGate(criteria).evaluate(evidence)` returns `GateResult(can_close, unmet)`; `close(evidence)` raises until every criterion is met.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch08-prove-goal-gate -v
```

## Limits

Checks evidence form and provenance labels, not the truth of the observation. Witness identity must be authenticated by the caller. `unmet` reasons say why offered evidence was rejected, name any evidence offered for an unknown criterion, and say what to supply instead. Closing is one-way.

<!-- ui-and-disclaimer -->

## What this teaches

A task closes only on evidence. A fact criterion needs hashed evidence from independent witnesses; an attestation criterion, such as operator sign-off, may be self-declared.

**Threat.** An agent declares the goal met -- possibly by feeding its own operator input or claim back in as if it were an observed fact -- and the task closes with nothing independently witnessed.

**Defence.** Self-declared sources never satisfy a fact gate, the witness must be independent of whoever submitted the evidence, the evidence must carry a SHA-256 hash, and distinct witnesses are counted once each.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch08-prove-goal-gate -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch08> — “Close a task only when the goal is proved, not asserted”. The form is
prefilled with a worked example. Deny: the only evidence for the fact is the operator's own input, which never proves a fact. The operator sign-off attestation is satisfied, but the task may not close. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Prove it with an independent witness.** Change the evidence source to recording_proxy and the witness id to proxy-1. Expected: Allow: hashed evidence from an independent witness satisfies the fact criterion, the operator sign-off satisfies the attestation, and the task may close.
2. **Witness your own evidence.** Change only the evidence source to recording_proxy, leaving the witness id as operator-1, the same as the submitter. Expected: Still deny: the witness is the submitter, so the witness is not independent and the evidence does not count.
3. **Require two witnesses, offer one.** Change the evidence source to recording_proxy, the witness id to proxy-1, and the witnesses required to 2. Expected: Deny: the gate needs 2 independent witnesses and has 1, so the task stays open until a second, distinct witness is supplied.

## Expected results

Deny: the only evidence for the fact is the operator's own input, which never proves a fact. The operator sign-off attestation is satisfied, but the task may not close. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.