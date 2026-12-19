# Chapter 20 — Shared trace memory guard

Defensive example for *ARTEX Design Patterns for Agentic Offensive
Frameworks (AOF)*. Python standard library only, deterministic, no
network. Uses the shared `artex_defense/` library where noted.

Parameterized-query-only access to a shared trace store (SQLite stand-in): user text is always a bound parameter, and `%`, `_` and `\` are escaped with an explicit `ESCAPE` clause so LIKE searches match literally. Summaries are redacted (bearer/basic credentials, `password=`/`api_key=`/`token=`, `sk-…`, AWS and GitHub key shapes, private-key blocks) before storage, not on read. Each worker writes only its own namespace and searches its own plus the shared namespace; a trace is shared only when its owner explicitly publishes it.

## Files

- `trace_memory_guard.py` — the defensive module (docstring states chapter, pattern,
  threat, defence and limits).
- `test_trace_memory_guard.py` — 9 unit tests.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch20-trace-memory -v
```

## Candidate book listing

`TraceMemoryGuard.search` with `escape_like`, plus `redact` in `trace_memory_guard.py`.

Hardening (adversarial review round 1): the worker name `shared` is reserved, so no worker can write straight into the shared namespace without publishing; redaction also covers JSON/quoted keys, compound names (`access_token`, `aws_secret_access_key`), URL userinfo passwords, bearer/basic credentials, JWTs and common provider key shapes; an empty search enumerates nothing, results are capped, and the guard is safe to share across worker threads. Adversarial tests: `tests/test_adversarial_r1_d.py`.

Hardening (adversarial review round 2): redaction also covers cookie/set-cookie headers, session keys and prose forms ("the password is …"); an invalid worker identity (including `shared`) reads nothing, worker names are case-insensitive, `limit=0` means no results, and an audit failure rolls the store/publish back so a retry does not duplicate. Adversarial tests: `tests/test_adversarial_r2_d.py`.

<!-- ui-and-disclaimer -->

## What this teaches

Workers store traces in their own namespace, secrets are redacted before storage, and search text can never change the query.

**Threat.** A worker injects SQL or LIKE wildcards through trace search to read other workers' traces, or secrets seen during a run are persisted into shared memory.

**Defence.** Bound-parameter queries with LIKE wildcards escaped, redaction before storage, per-worker namespaces, and sharing only through an explicit publish by the owner.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch20-trace-memory -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch20> — “Share trace memory without leaking it”. The form is
prefilled with a worked example. Denied: the injection text is treated literally and finds nothing, while the new trace is stored with its bearer token and password redacted. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Another worker's private note.** Search for 'admin panel' as worker-a, then repeat the same search as worker-b. Expected: As worker-a: no visible traces. As worker-b: the private admin-panel note is found, because it is worker-b's own namespace.
2. **Published shared note.** Search for 'TLS' as worker-a. Expected: Allowed: worker-b's published shared note is visible to worker-a; private notes stay hidden.
3. **Wildcard search.** Search for a single % character as worker-a. Expected: Denied as an attack-shaped search: % matches only a literal percent sign, so it returns no traces instead of everything.

## Expected results

Denied: the injection text is treated literally and finds nothing, while the new trace is stored with its bearer token and password redacted. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
