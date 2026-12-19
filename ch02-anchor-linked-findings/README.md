# Chapter 2 — Anchor-linked findings: finding anchor validator

**Pattern.** Every finding carries an anchor: the id of the asset it was
observed on, plus the SHA-256 witness hash of the request/response pair
that proves the observation (`artex_defense.evidence.witness_hash`).

**Defensive code.** `anchor_validator.AnchorValidator` validates findings
against the known (authorized) asset ids and rejects:

- unanchored findings — no asset id, an asset outside the known set, or a
  witness that is missing or not a SHA-256 hex digest;
- duplicate anchors — the same `(asset_id, witness)` reported twice is one
  observation counted twice; the first wins, later duplicates are rejected;
- duplicate finding ids, empty titles, unknown severities.

`export_signed_bundle(...)` exports a fully valid set as an HMAC-signed
bundle (findings sorted by id, so the signed bytes are deterministic) and
is fail-closed: one invalid finding blocks the whole export, and an empty
set is refused — a signed bundle of zero findings would look like a
complete clean report. `verify_export(...)` checks the bundle shape and
version, the signature, *and* re-runs anchor validation; a malformed
bundle returns `False`, never raises. The witness must be exactly 64
lower-case hex characters (a trailing newline makes a different anchor
and is rejected), severity case is normalized (`"High"` becomes
`"high"`), malformed findings are rejected with a reason instead of
crashing the validator, and the known-asset set cannot be widened after
construction. Asset and finding ids are compared after Unicode NFC
normalization (as in Ch. 1), so the same id stored decomposed in one
system and composed in another still matches; titles containing
newlines or control characters are rejected, because titles flow into
reports and logs where a newline forges a second record. A rejected
finding reserves neither its id nor its anchor: a corrected finding
with the same id later in the same list is accepted. Use a long random
key (32+ bytes) from a vault.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch02-anchor-linked-findings -v
```

**What it does not do.** The witness hash proves the exported bundle
matches the recorded traffic and that the key holder signed it. It does not
prove the observation was truthful, that the traffic came from the named
asset, or that the severity judgement is right. Key storage/rotation is
out of scope; the example key in the tests is not a real secret. The
validator has no memory across calls and the bundle carries no run id
or timestamp: re-exporting the same set produces the identical bundle,
and a bundle from an earlier run still verifies. If replay across runs
matters, bind a run id into the findings (for example in the title) or
track exported signatures yourself.

<!-- ui-and-disclaimer -->

## What this teaches

Every finding carries an anchor: the asset it was observed on plus the SHA-256 hash of the recorded request/response pair that proves the observation. Findings without a valid anchor cannot be reproduced or retested.

**Threat.** Unanchored findings enter the report, one observation is counted twice under two finding ids, or a bundle is edited after export so it no longer matches what was reported.

**Defence.** The validator rejects findings with a missing or unknown asset, a missing or malformed witness hash, a duplicate anchor or a duplicate id. Export is all-or-nothing: one invalid finding blocks the whole HMAC-signed bundle.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch02-anchor-linked-findings -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch02> — “Reject findings that are not tied to recorded evidence”. The form is
prefilled with a worked example. Deny: F-1 is accepted, F-2 is rejected as a duplicate anchor (same asset and same recorded traffic as F-1), F-3 is rejected because payments.example.com is not a known asset, and the signed export is blocked. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Report only anchored, distinct findings.** Delete the F-2 and F-3 lines, leaving only F-1. Expected: Allow: F-1 is accepted, the signed bundle is exported, and re-verifying the bundle passes.
2. **Anchor F-3 to a known asset.** Change F-3's asset from payments.example.com to www.example.com, leaving F-2 in place. Expected: Still deny, but only F-2 is rejected now: F-3 is accepted once its asset is known, while F-2 remains a duplicate of F-1's anchor.
3. **Remove the recorded traffic.** Change F-1's recorded traffic to 'none'. Expected: Deny: F-1 is rejected as unanchored because it has no witness hash, F-2 becomes the first finding with that anchor and is accepted, and F-3 is still rejected for its unknown asset.

## Expected results

Deny: F-1 is accepted, F-2 is rejected as a duplicate anchor (same asset and same recorded traffic as F-1), F-3 is rejected because payments.example.com is not a known asset, and the signed export is blocked. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.