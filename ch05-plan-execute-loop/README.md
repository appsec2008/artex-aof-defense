# Chapter 5 — Plan-execute loop: event-loop safety

**Pattern.** The agent loop wakes on events, plans, acts, and repeats.
Three independent guards keep it safe: a wake-up budget, sequence numbers
on events, and hard stops on iterations and on no-progress iterations.

**Defensive code.** `event_loop_safety` provides:

- `SequenceTracker` — a lost event shows up as a sequence gap
  (`(expected, received)`); duplicates and late arrivals are flagged and
  *not* handed to the handler again, so a replayed event cannot repeat
  its action (they still consume an iteration and a wake-up, so an
  endless replay stream terminates);
- `WakeupBudget` — wake-up requests coalesce (many `notify()` calls while
  one wake-up is pending count once) and total wake-ups are capped, so
  spurious wake-ups cannot spin the loop;
- `SafeEventLoop.run(events, handler)` — consumes events under all three
  guards and always terminates with a named stop reason: `completed`,
  `max_iterations`, `wakeup_budget`, `no_progress`, or `sequence_gap`
  (with `halt_on_gap=True` the loop stops *before* handling the event
  after a gap, rather than acting on an incomplete picture — the case
  that matters when the lost event was "stop" or "revoked").

The handler returns a progress token: `True` or a changed token means
progress; `False`/`None`/the same token repeatedly trips the
no-progress stop. A NaN or uncomparable token also counts as no
progress. Limits must be whole numbers (a float limit of 2.5 would
silently allow a third iteration), sequence numbers must be integers,
and the loop never pulls one event more than it handles, so a bounded
run does not swallow the next event — possibly the "stop" event — from
a stream. Note the boundary: a stream that ends exactly at
`max_iterations` (or the wake-up budget) reports that limit as the stop
reason, because the loop stops without peeking for one more event.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch05-plan-execute-loop -v
```

**What it does not do.** Each `run` is a fresh stream starting at
`expected_start`: reusing one loop for a continuing stream reads as a
gap unless `expected_start` is set to the next sequence number, and
`SequenceTracker`/`WakeupBudget` are single-stream objects with no
reset. `halt_on_gap` defaults to `False` — acting on an incomplete
picture after a lost event — so set it `True` when a lost event could
be "stop" or "revoked". Progress tokens must be immutable snapshots (a
hash or counter); returning the same list mutated in place reads as no
progress. The guards bound the loop; they cannot tell whether the
handler's notion of progress is honest — a handler returning
a fresh token every iteration defeats the no-progress stop, so progress
tokens should derive from state the handler cannot fake cheaply (for
example a hash of verified findings). Gap detection assumes one producer
numbering events from a known start; multi-producer streams need
per-producer sequences.

<!-- ui-and-disclaimer -->

## What this teaches

The agent loop wakes on numbered events, plans, acts, and repeats. Sequence numbers make a lost event show up as a gap, and hard limits stop the loop when it makes no progress or runs too long.

**Threat.** A lost 'stop' or 'revoked' event goes unnoticed and the agent acts on an incomplete picture, or the loop spins repeating work while making no progress.

**Defence.** The loop always ends with a named stop reason: it can halt at the first sequence gap before handling the next event, stop after a set number of consecutive no-progress iterations, and stop at iteration and wake-up budgets.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch05-plan-execute-loop -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch05> — “Stop the agent loop when an event goes missing”. The form is
prefilled with a worked example. Deny: event 2 never arrives, so when event 3 shows up the loop stops with reason sequence_gap after handling only events 0 and 1, rather than acting without knowing what event 2 said. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Deliver every event in order.** Change the sequence numbers to 0, 1, 2, 3, 4. Expected: Allow: all 5 events are handled and the loop completes with no gaps.
2. **Make no progress.** Change the sequence numbers to 0, 1, 2, 3, 4 and set progress to 'no progress'. Expected: Deny: the loop stops with reason no_progress after handling 3 events, instead of working through the whole list achieving nothing.
3. **Ignore the gap and keep going.** Set 'Stop at the first missing event?' to 'no', leaving the sequence numbers as 0, 1, 3, 4, 5. Expected: The loop completes and handles all 5 events, but the result warns that event 2 was lost -- it acted on an incomplete picture, which is what halting on the gap prevents.

## Expected results

Deny: event 2 never arrives, so when event 3 shows up the loop stops with reason sequence_gap after handling only events 0 and 1, rather than acting without knowing what event 2 said. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.