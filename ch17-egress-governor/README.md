# Chapter 17 — Egress noise governor

Defensive use case: an agent's outbound requests pass a per-target rate
and concurrency governor that honours server backoff and only caches
responses that pass the cache rule.

- **Threat:** an agent loop hammers a target (self-inflicted denial of
  service, lockout, IP ban), ignores `Retry-After`, or caches a 403/404
  error page carrying `Set-Cookie` and serves it to other sessions
  (cache poisoning).
- **Defence (`egress_governor.py`):** a token bucket per target (burst +
  steady rate), a per-target in-flight concurrency cap, a cooldown after
  429/503 honouring `Retry-After` in seconds or HTTP-date form (a missing
  or unreadable header still cools down briefly; an absurd one is
  capped), and `should_cache` refusing error responses with
  `Set-Cookie`, `no-store`/`private`/`no-cache` and `Vary: *`
  responses, and statuses outside a small cacheable allow-list.
  Targets are normalized to a bare lowercase host (numeric IP
  spellings collapse to the canonical address), so spelling variants
  share one bucket; configuration is validated at setup, a backwards
  or broken clock fails closed, the number of distinct targets
  tracked is bounded (idle refilled buckets are evicted before a new
  target is refused, and cooldown state overflow fails closed rather
  than evicting another target's cooldown), and state changes are
  lock-guarded. Blocked attempts can be audited. Clock and wall clock
  are injected, so tests are deterministic.
- **Limits:** in-process state; a fleet of agents needs a shared limiter.
  The governor throttles volume, not content — pair with scope (Ch. 4)
  and replay (Ch. 14) checks. A plain 200 with `Set-Cookie` may be
  marked cacheable; a shared cache must still strip `Set-Cookie`
  before storing, and apply its own rule for responses to
  Authorization-bearing requests, which `should_cache` cannot see.
  Prefer `slot()` over paired `acquire()`/`release()`.

Run: `python3 -m unittest discover -s ch17-egress-governor -v`
(from the repository root). No network.

<!-- ui-and-disclaimer -->

## What this teaches

Outbound requests pass a per-target rate limit and concurrency cap, honour server backoff, and only cache responses that pass the cache rule.

**Threat.** An agent loop hammers a target, ignores Retry-After, or caches an error page carrying Set-Cookie and serves it to other sessions.

**Defence.** A token bucket (burst plus steady rate), a cooldown after 429/503 that honours Retry-After, and a cache rule that refuses 403/404 responses with Set-Cookie.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch17-egress-governor -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch17> — “Stop an agent hammering a target”. The form is
prefilled with a worked example. 5 of 8 requests are allowed and 3 are blocked by the rate limit, with a retry wait of 0.50 seconds. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Fit inside the burst.** Set Requests to try to 3, keeping the burst scenario and burst allowance 5. Expected: Allowed: all 3 requests pass, because they fit inside the burst allowance.
2. **Honour Retry-After.** Choose the scenario 'Server said wait (429 with Retry-After)' with Retry-After seconds 30. Expected: Denied: the first request passes, then the next is blocked by the 30-second cooldown.
3. **Cache-poisoning guard.** Choose the cache scenario, then try status 403 and afterwards status 200 (both carry Set-Cookie in this demo). Expected: 403 is refused for caching; 200 may be cached. In this demo only the error response is refused; a shared cache must still strip Set-Cookie from the 200 before storing it.

## Expected results

5 of 8 requests are allowed and 3 are blocked by the rate limit, with a retry wait of 0.50 seconds. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.