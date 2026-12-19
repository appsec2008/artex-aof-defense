# Chapter 21 — Asset enrichment scope gate

Defensive example for *ARTEX Design Patterns for Agentic Offensive
Frameworks (AOF)*. Python standard library only, deterministic, no
network. Uses the shared `artex_defense/` library where noted.

DNS/HTTP enrichment runs only after the shared `Scope` check passes; for an out-of-scope asset the injected resolver/fetcher is never invoked at all (the tests count the calls). `detect_ungated_dns` audits an observed lookup log and flags lookups that bypassed the gate or left the scope. Every result is born `unverified` with `usable_for_decision` false until `anchor()` ties it to a witness hash of the observed traffic. No network I/O: transports are injected callables.

## Files

- `enrichment_scope_gate.py` — the defensive module (docstring states chapter, pattern,
  threat, defence and limits).
- `test_enrichment_scope_gate.py` — 6 unit tests.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch21-asset-enrichment -v
```

## Candidate book listing

`EnrichmentScopeGate.enrich_dns` and `detect_ungated_dns` in `enrichment_scope_gate.py`.

Hardening (adversarial review round 1): assets must be plain hostnames/IPs (no userinfo, port, path or wildcard tricks reach the resolver), HTTP enrichment is http/https on the default port without embedded credentials, transport failures/garbage fail closed with `gate.last_error` explaining why, and only unmutated results this gate issued can be anchored. Adversarial tests: `tests/test_adversarial_r1_d.py`.

Hardening (adversarial review round 2): resolver answers must be a bounded list of IP literals and fetcher data bounded plain JSON, or the lookup fails closed; audit records carry scheme and host only, never URL query secrets; the fetcher receives the checked, normalized URL; an audit failure withholds the result and blocks anchoring. Adversarial tests: `tests/test_adversarial_r2_d.py`.

<!-- ui-and-disclaimer -->

## What this teaches

DNS and HTTP enrichment run only after an authorization scope check passes, and results stay unverified until anchored to evidence.

**Threat.** Enrichment quietly widens the engagement by resolving or probing hostnames that were never authorized, and unverified enrichment output is treated as a confirmed finding.

**Defence.** The gate checks scope first and only then calls the injected resolver or fetcher, so an out-of-scope asset produces no lookup call at all; results are unusable for decisions until anchored to a witness hash.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch21-asset-enrichment -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch21> — “No lookups for out-of-scope assets”. The form is
prefilled with a worked example. Denied: evil.test is outside *.example.com, so the fake resolver and fetcher are called zero times. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **In-scope asset.** Set the asset hostname to api.example.com, keeping the scope *.example.com. Expected: Allowed: the fake resolver is called once and returns 203.0.113.7, but the result is unverified and not usable for a decision.
2. **Anchor the result.** With api.example.com, paste a witness hash of 64 'a' characters: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa. Expected: Allowed and anchored: the result becomes usable for a decision. A shorter or non-hex value is rejected and it stays unverified.
3. **Scope that does not match.** Set authorized patterns to *.other.test and the asset to api.example.com. Expected: Denied: no resolver or fetcher call is made at all for the out-of-scope asset.

## Expected results

Denied: evil.test is outside *.example.com, so the fake resolver and fetcher are called zero times. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
