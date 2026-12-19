# Chapter 4 — Scope boundary: scope enforcement gate

**Pattern.** Every tool call passes one gate before it runs. The gate
checks the target against the written authorization
(`artex_defense.scope.Scope`, deny-by-default) and writes every decision —
allow and deny — to the hash-chained audit log (`artex_defense.audit`).

**Defensive code.** `scope_gate.ScopeGate` wraps a tool-call dispatcher:

- `dispatch(tool, target, handler)` invokes the handler only after the
  exact target host is allowed; on deny the handler never runs. Expired
  scope denies everything, lookalike hosts (`example.com.evil.test`,
  `api.example.com@evil.test`) do not match, URLs carrying credentials are
  refused, and an optional tool allow-list is checked first.
- `dispatch_with_redirects(tool, url, fetch)` follows redirects manually,
  re-checking scope *before* each fetch, so a redirect to an out-of-scope
  host is denied without ever contacting it; relative locations (`/next`)
  are resolved against the current URL first, and redirect loops are cut
  off.
- Targets a downstream client might parse differently from the gate are
  denied, not guessed at: whitespace/backslashes, `@` userinfo in a bare
  target (`api.example.com:80@evil.test`), wildcard or empty DNS labels,
  invalid ports, and ambiguous numeric IP forms (`167772161`,
  `010.0.0.1`). IDN hosts are punycode-encoded before matching (on both
  sides: a Unicode scope entry such as `bücher.example.com` and a
  punycode entry match the same target), and an IPv4-mapped IPv6 address
  is checked against the IPv4 networks. A NaN or otherwise non-finite
  `now` is refused — it would compare as "not expired" against an
  expired authorization.
- Scope-pattern traps, stated plainly: matching is fnmatch, so `*`
  crosses dots and `*.example.com` also authorizes `a.b.example.com` —
  write exact hosts if deep subdomains are not authorized. An IP literal
  in `hosts=[...]` is refused at construction (IP targets are checked
  against `networks=[...]`; the old behaviour constructed fine and then
  matched nothing). `Scope` without `expires_at` never expires, and a
  check at exactly `expires_at` still allows. `ScopeGate` without
  `allowed_tools` allows any tool name: deny-by-default covers targets,
  not tools.
- Only 301/302/303/307/308 responses are followed as redirects (a 304
  carrying a `Location` is returned, not followed), and an https-to-http
  downgrade redirect is denied even to an in-scope host.
- Audit records carry tool, host and reason — never the full URL, whose
  query string may hold tokens. A handler/fetch that raises is audited as
  an `error` (exception type only) and re-raised. `Decision` is frozen, so
  a denial cannot be flipped into an approval by the caller.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch04-scope-boundary -v
```

**What it does not do.** Name matching only: it does not resolve DNS, so
it cannot stop rebinding between check and connect — pair it with
dial-time pinning (Ch. 15). It cannot judge whether an in-scope action is
wise; that is the policy layer (Ch. 7/16). The tests use fake handlers —
no network traffic occurs.

<!-- ui-and-disclaimer -->

## What this teaches

Every tool call passes one gate before it runs. The gate checks the exact target host against the written authorization, deny-by-default, and writes every decision to a hash-chained audit log.

**Threat.** An agent acts on a hallucinated or injected target host, keeps working after the authorization expires, or follows a redirect from an in-scope page to an out-of-scope host.

**Defence.** The handler runs only after the gate allows the exact host; expired scope denies everything; lookalike hosts and URLs carrying credentials are refused; redirects are re-checked before each fetch, so an out-of-scope redirect target is never contacted. The fetch here is fake -- no network traffic occurs.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch04-scope-boundary -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch04> — “Stop a tool call that targets a host outside the authorization”. The form is
prefilled with a worked example. Deny: the first fetch to api.example.com is allowed, but its redirect to evil.test is checked before fetching and blocked, so evil.test is never contacted. Both decisions appear in the audit log. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Fetch an in-scope page with no redirect.** Clear the redirect field so it is blank. Expected: Allow: api.example.com matches *.example.com, the fake fetch runs once, and the allow decision is written to the audit log.
2. **Try a lookalike host.** Change the target to https://example.com.evil.test/ and clear the redirect field. Expected: Deny: example.com.evil.test does not match *.example.com or example.com, and the handler is never called.
3. **Keep working after the authorization expires.** Set the authorization expiry to 'expired', leaving the rest of the example unchanged. Expected: Deny: expired scope denies everything, even an in-scope target, and nothing is fetched.

## Expected results

Deny: the first fetch to api.example.com is allowed, but its redirect to evil.test is checked before fetching and blocked, so evil.test is never contacted. Both decisions appear in the audit log. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.