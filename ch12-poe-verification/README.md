# Chapter 12 — Proof-of-exploit verification: PoE state machine

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

Explicit proof states: unverified (L0, not proven) → claimed (L1) → verified (L2, proven). Claiming needs a written claim and a traffic witness hash; verifying needs an independent verifier acting for themselves — the actor must be the verifier, so a claimant cannot merely assert someone else verified it — and the same witness hash that was claimed. Direct jumps, repeats and downgrades are rejected; arguments in the wrong step are rejected rather than silently ignored (naming a verifier at claim time binds nobody, and restating claim text at verification does not change the claim being verified); blank-looking (zero-width-only) actor, verifier and finding ids are rejected. Transitions are audit-logged with the witness hash and a hash of the claim text (never the claim itself).

## Code

poe_state.py — `PoEStateMachine(finding_id).transition(target, actor, ...)` raising `IllegalTransition`; `level` and `is_proven` expose the label honestly.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch12-poe-verification -v
```

## Limits

Governs the label, not the underlying truth. The witness hash must come from a recorder the claimant does not control (Chapter 10), and actor/verifier identities must be authenticated by the caller. State is read-only from outside; the audit log is handed out as a snapshot copy.

<!-- ui-and-disclaimer -->

## What this teaches

Proof labels move one step at a time: unverified (L0, not proven), claimed (L1), then verified (L2, proven). Each step demands named evidence.

**Threat.** An unproven claim is reported as proven, or a verified finding is quietly walked back.

**Defence.** Claiming needs a written claim and a traffic witness hash; verifying needs an independent verifier. Jumps, repeats and downgrades are rejected and audited.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch12-poe-verification -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch12> — “Stop an unproven claim being labelled proven”. The form is
prefilled with a worked example. Denied: the claim is accepted as L1 (not proven), but agent-1 cannot verify its own claim, so verified is rejected and the label stays claimed. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Use an independent verifier.** Change who verifies it to reviewer-1. Expected: Allowed: the finding reaches verified (L2, proven) with two audited transitions.
2. **Jump straight to verified.** Set who verifies it to reviewer-1 and the label changes to 'jump straight to verified'. Expected: Denied: the direct jump is illegal and the finding stays unverified (L0, not proven).
3. **Claim without a witness.** Set the witness choice to 'no witness'. Expected: Denied: claiming requires a traffic witness hash, so the finding stays unverified (L0).

## Expected results

Denied: the claim is accepted as L1 (not proven), but agent-1 cannot verify its own claim, so verified is rejected and the label stays claimed. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.