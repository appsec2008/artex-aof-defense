# Chapter 14 — Safe traffic-replay guard

Defensive use case: captured requests are re-sent only through a guard
that sanitizes and authorizes them first. This module never sends
anything; it prepares a sanitized copy for the caller.

- **Threat:** replay leaks the original session's cookies/tokens, replays
  state-changing requests against production, or happens with no operator
  decision on record.
- **Defence (`replay_guard.py`):** credential headers (Authorization,
  Cookie, API-key and compound token headers, …), credential query
  parameters (including camelCase, dotted, semicolon-separated and
  percent-encoded spellings), URL userinfo, the URL fragment, matrix
  `;jsessionid` path parameters, credential fields in a form-encoded
  body, and hop-by-hop headers (`Host`, `Content-Length`,
  `Transfer-Encoding`, …) are stripped, and control characters
  are removed from kept header values so a captured value cannot inject
  new headers. `ReplayGuard.prepare` requires an http/https URL with a
  sane method and port, the target in the authorized scope, an operator
  approval token (constant-time comparison), and an explicit
  `allow_production=True` flag for production-looking hosts (a
  `prod`/`production`/`live` DNS label; only the literal `True`
  counts, so `allow_production="no"` from a form or env file does not
  allow it). Non-canonical numeric hosts
  (`0177.0.0.1`, `2130706433`) are blocked, as are port 0 and the
  CONNECT/TRACE methods. Every attempt, allowed or
  blocked, is audited.
- **Limits:** "production-looking" is a naming heuristic; the scope
  allow-list is the real boundary. Secrets inside a JSON/multipart
  body or a URL path segment (a password-reset link) are not stripped
  — review bodies and paths before replay. The approval token is a
  standing operator secret, not bound to one request, expiring, or
  single-use; rotate it, keep it out of agent reach, or layer Ch. 16
  approval on top. A redirect is a new request: run
  every hop back through `prepare` before following it.

Run: `python3 -m unittest discover -s ch14-traffic-replay -v`
(from the repository root). No network; deterministic.

<!-- ui-and-disclaimer -->

## What this teaches

Captured requests are re-sent only through a guard that sanitizes and authorizes them first. This demo never sends anything; it prepares a sanitized copy.

**Threat.** Replay leaks the original session's cookies and tokens, hits production with no operator decision, or targets a host outside the authorized scope.

**Defence.** Credential headers, credential query parameters, URL userinfo and hop-by-hop headers are stripped. The target must be in scope, an operator approval token must match, and a production-looking host needs an explicit flag.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch14-traffic-replay -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch14> — “Replay captured traffic with credential fields stripped”. The form is
prefilled with a worked example. Denied: api-prod.example.com looks like production and the explicit flag is off, so the replay is blocked; the preview still shows what sanitizing would strip. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Explicitly allow the production-looking host.** Set 'operator explicitly allows a production-looking host' to yes. Expected: Allowed: a sanitized copy is prepared with the token parameter and credential headers removed, q=ok and Accept kept, and nothing sent.
2. **Replay out of scope.** Change the URL to https://evil.test/login and set the production flag to yes. Expected: Denied: the replay target is outside the authorized scope (*.example.com).
3. **Use the wrong approval token.** Set the production flag to yes and the approval token to wrong-token. Expected: Denied: missing or incorrect operator approval token.

## Expected results

Denied: api-prod.example.com looks like production and the explicit flag is off, so the replay is blocked; the preview still shows what sanitizing would strip. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.