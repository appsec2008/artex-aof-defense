# Chapter 6 — Intent ticket: atomic work-ticket claim

**Pattern.** A unit of agent work is a ticket. Exactly one worker holds it
at a time: claiming is a single atomic conditional update in SQLite, the
claim carries a lease (expiry time), and every claim issues a
monotonically increasing fencing token. Writes are accepted only from the
current owner presenting the current token before the lease expires.

**Defensive code.** `intent_ticket.TicketStore` (file path shared by
workers, or `:memory:`) provides:

- `claim(ticket_id, owner, lease_seconds, now)` — atomic claim of an open
  or lease-expired ticket; under concurrency exactly one claimant wins,
  everyone else gets `None`;
- `heartbeat` / `complete` / `release` — guarded writes. A *stale writer*
  (paused past its lease, ticket reclaimed) is rejected by fencing-token
  mismatch on every write, so it cannot overwrite the new owner's result;
  even without a reclaim, writes after your own lease expires are refused
  (including `release` — an expired ticket returns through
  `recover_expired` or the next claim). A heartbeat can extend a lease
  but never shorten it;
- `recover_expired(now)` — crash recovery: lease-expired claimed tickets
  return to the pool with the token bumped, fencing the presumed-dead
  owner before anyone reclaims.

All methods take an explicit `now`, so behaviour is deterministic in
tests; production callers pass `time.time()`. Lease lengths and clocks
must be finite: an infinite lease or a NaN clock would claim a ticket
forever, never expiring or recoverable. Owner, ticket id, title and
result must be real non-empty strings (no silent SQLite type coercion);
ticket ids and owner names are compared after Unicode NFC normalization
(as in Ch. 1), and titles/results containing newlines or control
characters are refused. A duplicate `create_ticket` raises a clear
`ValueError`, the store works as a context manager, and using a closed
store raises `RuntimeError`. `claim` returning `None` covers three
cases — ticket missing, already done, or held under a live lease; call
`get(ticket_id)` to tell them apart instead of retrying blindly (a typo
in the ticket id otherwise looks exactly like contention). `heartbeat`
returns only `True`/`False` and does not update the frozen `Claim`:
`claim.lease_expires_at` stays the original expiry, and the store's
lease (see `get`) is authoritative.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch06-intent-ticket -v
```

**What it does not do.** One SQLite file is one coordination point — right
for a single host, not a distributed lock service. The default path is
`:memory:`: a store built without a path is private to that object and
gone when it closes, so workers that each build a default store share
nothing and can each claim the "same" ticket. Pass one shared file path
for workers that must coordinate. Lease timing assumes
workers' clocks roughly agree. Fencing protects writes through this
store; a stale worker writing to some other system must present the token
there too for that system to reject it. A lease alone never stops a stale
writer — the token does.

<!-- ui-and-disclaimer -->

## What this teaches

A unit of agent work is a ticket that exactly one worker may hold at a time. Claiming it is one atomic update, the claim carries a lease with an expiry time, and every claim issues a fencing token that only ever increases.

**Threat.** Two agents do the same work twice, or a paused worker wakes after its ticket was reclaimed and overwrites the new owner's result. A lease alone does not stop that stale writer; it only decides when reclaim is allowed.

**Defence.** Reclaiming an expired ticket raises the fencing token, and writes are accepted only from the current owner presenting the current token before the lease expires -- so every write from the previous holder is rejected. The clock here is fixed, so the timeline is exact.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch06-intent-ticket -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch06> — “Fence out a stale worker whose ticket was reclaimed”. The form is
prefilled with a worked example. Deny for the stale worker: worker-a claims with token 1 and a 60-second lease, worker-b reclaims at 90 seconds with token 2, worker-a's late write is rejected by token mismatch, and worker-b's result is the one stored. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Second worker arrives while the lease is live.** Change the delay from 90 to 30 seconds. Expected: Allow: worker-b's claim is refused because worker-a's 60-second lease is still live, and worker-a completes the ticket normally.
2. **Arrive exactly when the lease expires.** Change the delay from 90 to exactly 60 seconds. Expected: Deny for the stale worker: at the expiry moment the lease is already expired, so worker-b reclaims with token 2 and worker-a's write with token 1 is rejected.
3. **Give the first worker a longer lease.** Change the lease length from 60 to 120 seconds, keeping the delay at 90. Expected: Allow: worker-a's lease is still live at 90 seconds, worker-b's claim is refused, and worker-a completes the ticket.

## Expected results

Deny for the stale worker: worker-a claims with token 1 and a 60-second lease, worker-b reclaims at 90 seconds with token 2, worker-a's late write is rejected by token mismatch, and worker-b's result is the one stored. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.