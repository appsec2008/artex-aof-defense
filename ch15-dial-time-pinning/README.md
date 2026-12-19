# Chapter 15 — Dial-time DNS pinning checker

Defensive use case: resolve a hostname once, pin the answer, dial the
pinned address, and keep the hostname for TLS SNI and the Host header.

- **Threat:** DNS rebinding (in-scope public answer at check time,
  private/internal answer at dial time) and redirects from a public name
  to private addresses such as cloud metadata endpoints.
- **Defence (`pinning.py`):** `pin` resolves once through an injected
  resolver, checks scope, and blocks public names resolving to
  non-public addresses (private, loopback, link-local, CGNAT shared
  space, reserved, or IPv6 forms embedding a private IPv4) unless
  `allow_private` is explicitly set. Non-canonical numeric hosts
  (`0177.0.0.1`, `0x7f000001`, `2130706433`, `127.1`) are blocked.
  `verify` re-resolves and blocks any answer that differs from the pin,
  and checks SNI/Host agreement (with a valid port) with the pinned
  hostname. Re-pinning a different answer is refused unless the caller
  passes `allow_repin=True` (only the literal `True` counts, for
  `allow_private` too). `check_redirect` validates each redirect
  hop — http/https or relative, no userinfo, IP literals included — and
  pins the target on success, so the dial cannot race a second
  resolution; a relative redirect also resolves and pins its origin,
  so "stays on the current host" cannot mean "stays on a metadata
  address".
- **Limits:** check every redirect hop and dial `pinned_ips()` for the
  approved target; TTL expiry means re-pinning deliberately with
  `allow_repin=True`, never silently, and re-check scope before
  dialling an older pin (`pinned_ips()` does not). Scope and SNI/Host
  are checked only when supplied (`scope=`, `sni=`, `host_header=`),
  and redirect scheme downgrade and non-standard ports are not
  checked. The resolver is injected, so tests
  use scripted answers and no network.

Run: `python3 -m unittest discover -s ch15-dial-time-pinning -v`
(from the repository root).

<!-- ui-and-disclaimer -->

## What this teaches

Resolve a hostname once, pin the answer, dial the pinned address, and keep the hostname for TLS SNI and the Host header. This demo uses a fake resolver; no real DNS.

**Threat.** DNS rebinding: an in-scope public answer at check time becomes a private or internal answer at dial time, or a redirect points at a metadata endpoint.

**Defence.** A second resolution that differs from the pin is blocked, public names resolving to non-public addresses are blocked, SNI and Host must match the pinned name, and every redirect hop is checked.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch15-dial-time-pinning -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch15> — “Stop a hostname switching to a private address”. The form is
prefilled with a worked example. Denied: the first answer pins a public address, but the second answer is the link-local metadata address 169.254.169.254, so dialling is blocked. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Keep the DNS answer stable.** Change the second fake DNS answer to 93.184.216.34, the same as the first. Expected: Allowed: the resolution matches the pin and the redirect to cdn.example.com resolves publicly.
2. **Change to a different public address.** Change the second fake DNS answer to 93.184.216.35. Expected: Denied: the second resolution differs from the pin, so it is treated as possible DNS rebinding.
3. **Redirect to a name resolving privately.** Change the second fake DNS answer to 93.184.216.34 and the redirect to https://sneaky.example.com/. Expected: Denied: the redirect is blocked because that name resolves to the non-public address 169.254.169.254.

## Expected results

Denied: the first answer pins a public address, but the second answer is the link-local metadata address 169.254.169.254, so dialling is blocked. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.