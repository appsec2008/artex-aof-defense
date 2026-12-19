# Chapter 11 — Finding/traffic binding: binding verifier

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

Each finding version is hash-bound to its title and its traffic witness hashes, so swapping the title of a verified finding breaks the binding. A weaker re-save cannot overwrite a verified finding (downgrade on re-save is rejected), versions must be positive integers that increase (NaN/float versions used to bypass the check), strength spellings are normalised (` Verified ` is stored as `verified`), and checking against the same recorded pair twice verifies against the one bound witness hash, traffic hashes must be real SHA-256 digests bound once each, and signed export bundles are refused if a credential shape survives scrubbing — including `password=`/`token=` fields, PEM keys and URL userinfo, not only headers. Signing keys must be at least 16 bytes; `verify_export` returns `False` for any malformed or internally inconsistent bundle instead of raising.

## Code

binding_verifier.py — `BindingVerifier.save(...)`, `verify_binding(finding_id, traffic_pairs)`, `export_bundle(finding_id, key)` / `verify_export(...)` using shared `sign_bundle`/`verify_bundle`/`witness_hash`.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch11-finding-traffic-binding -v
```

## Limits

Binding proves the finding matches the recorded traffic, not that the traffic proves the claim. Signing-key custody is the caller's problem. `save` has no actor of its own: authenticate who may save, because an equal-strength re-save with new traffic is a legitimate new version, not a downgrade. Returned and exported records are copies. `save` does not scrub the title: a credential-shaped title is stored as given and only the signed export is refused, so redact titles (Chapter 10) before saving. When composing with Chapter 10, bind and check the recorder's redacted stored pairs; the raw pre-redaction traffic hashes differently and will not match.

<!-- ui-and-disclaimer -->

## What this teaches

Each finding version is hash-bound to the traffic witness hashes that support it. Re-saves must raise the version and may not lower the strength.

**Threat.** A finding is detached from its traffic, or a later weaker re-save silently overwrites a verified finding.

**Defence.** Downgrade re-saves are rejected, the binding is checked against the actual traffic pairs, and signed exports are refused if a credential shape is present.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch11-finding-traffic-binding -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch11> — “Stop a weaker re-save overwriting a verified finding”. The form is
prefilled with a worked example. Denied: a claimed re-save cannot overwrite the verified finding, which stays at version 1, verified, with its binding intact and a verifiable signed export. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Re-save at the same strength.** Set the re-save strength to verified, keeping version 2 and the same traffic. Expected: Allowed: the re-save is accepted, the binding matches, and the signed export verifies.
2. **Check against different traffic.** Set the re-save strength to verified and the traffic check to 'different traffic'. Expected: Denied: the binding does not match traffic whose second response changed.
3. **Put a credential in the title.** Set the title to 'leak Authorization: Bearer example-token' and the re-save strength to verified. Expected: Denied: the signed export is refused because a credential shape is present in the finding.

## Expected results

Denied: a claimed re-save cannot overwrite the verified finding, which stays at version 1, verified, with its binding intact and a verifiable signed export. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.