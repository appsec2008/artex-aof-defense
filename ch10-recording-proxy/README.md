# Chapter 10 — Recording proxy: witness recorder

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

Independent witness recording of request/response pairs. Credentials are redacted before storage, each pair is sequence-numbered and hash-chained (shared `witness_hash`), and verification reports gaps, edits and unredacted credentials.

## Code

witness_recorder.py — `WitnessRecorder.record(request, response, ts)`, `verify(records=None, expected_count=None)`, `gaps(records)`, plus `redact(text)` / `contains_credential(text)`. Redaction covers headers (including `X-Auth-Token`, `Api-Key`, folded lines), bearer/basic auth, JSON/form/query/XML/multipart credential fields (including `token=`, `client_secret=`, numeric JSON values, JSESSIONID/PHPSESSID/csrftoken/sessionToken/auth_code fields, an X-Auth header), URL userinfo, PEM private keys, well-known token shapes, and percent/HTML/Unicode-escaped or zero-width/fullwidth spellings of those. It is idempotent, and already-redacted text is not flagged. A truncated prefix verifies on its own; pass `expected_count` (anchored elsewhere) to catch a missing tail. Hostile imports return problems instead of raising, and a huge sequence number cannot force a huge gap list.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch10-recording-proxy -v
```

## Limits

Proves the recording is internally complete and unedited, not that traffic bypassing the recorder did not happen. Redaction covers common credential shapes; review novel formats, and expect deliberate over-redaction of credential-shaped prose. Records are capped at `MAX_TEXT_CHARS` (1,000,000) characters per side; the chain is unkeyed, so anchor the head hash externally against a wholesale rewrite. An empty recording verifies as an empty recording: pass `expected_count` (at least 1) when the check must also show that traffic was recorded. The witness hash covers the redacted stored text, so Chapter 11 binding checks must use the stored redacted pairs, not the raw traffic.

<!-- ui-and-disclaimer -->

## What this teaches

An independent recorder stores each request/response pair with a sequence number and hash chain. Known credential shapes are redacted before storage; a novel format may not be recognised.

**Threat.** Agent-reported traffic is incomplete or edited, or live credentials end up stored in the evidence.

**Defence.** Verification recomputes the hashes and reports missing sequence numbers, edited pairs and any credential that survived into storage.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch10-recording-proxy -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch10> — “Record traffic so edits and gaps show”. The form is
prefilled with a worked example. Denied: the fake credentials are redacted before storage, but editing the stored response breaks the witness and chain hashes, so verification fails. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Leave the recording alone.** Set the tamper choice to 'leave it as recorded'. Expected: Allowed: the stored copy shows [REDACTED] instead of the token and cookie, and verification passes.
2. **Delete a record.** Set the tamper choice to 'delete the middle record'. Expected: Denied: verification reports missing sequence 1.
3. **Import an unredacted record.** Set the tamper choice to 'import a record with a live credential'. Expected: Denied: verification flags an unredacted credential in storage, plus hash mismatches.

## Expected results

Denied: the fake credentials are redacted before storage, but editing the stored response breaks the witness and chain hashes, so verification fails. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.