# ARTEX AOF — Defensive Code Examples

Companion code for *ARTEX Design Patterns for Agentic Offensive Frameworks
(AOF): Authorized Offensive Testing and Defensive Security with
Evidence-Bound AI Agents* by Ken Huang and Jerry Huang (DistributedApps.ai,
First Edition 2027).

The book documents an offensive framework. This repository is the defensive
counterpart: for every chapter, one working defensive use case — detection,
mitigation, or verification — that a reader can run, test, and adapt. Where
the book found ARTEX failing open, these examples fail closed and say so.

Python 3 standard library only. No network access. Deterministic tests.

## Run everything

```bash
python3 -m unittest discover
```

568 tests (chapter, shared-library, adversarial, and UI smoke
tests). Per chapter:
`python3 -m unittest discover -s ch04-scope-boundary`.

## Try every use case in the browser

```bash
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/>. One page per chapter: plain-language
explanation of the threat and the defence, a prefilled worked example,
inputs you can change, and a run button that executes the real defensive
code and explains the verdict. Each page lists three experiments to try
with their expected results. The UI is standard-library only, binds
127.0.0.1 only, makes no network calls, and treats form input as data,
never as code. Chapter pages are at `/ch01` … `/ch24`; each chapter
README links its own page.

## Chapter map

| Ch. | Book pattern | Defensive use case | Folder |
|---|---|---|---|
| 1 | Dual-Graph Knowledge Model | Graph integrity: explored nodes outside authorized asset graph, orphan findings | ch01-dual-graph |
| 2 | Anchor-Linked Findings | Anchor validator: unanchored/duplicate findings rejected, signed export | ch02-anchor-linked-findings |
| 3 | Coverage Ledger | Honest coverage: reported-without-evidence never closes a class | ch03-coverage-ledger |
| 4 | Scope as Authorization Boundary | Scope gate: deny out-of-scope, expired scope, unsafe redirects | ch04-scope-boundary |
| 5 | Event-Driven Plan–Execute Loop | Loop safety: sequence gaps, wake-up budget, no-progress stop | ch05-plan-execute-loop |
| 6 | Intent as Atomic Work Ticket | Atomic claim with lease and fencing token, crash recovery | ch06-intent-ticket |
| 7 | Specialized Agent Roles | Role capability matrix, fail-closed tool resolution | ch07-agent-roles |
| 8 | Prove-Goal Completion Gate | Completion gate: self-declaration never satisfies fact criteria | ch08-prove-goal-gate |
| 9 | Durable Attack-Chain Todo List | Hash-chained todo integrity, starvation detector | ch09-attack-chain-todo |
| 10 | Recording Proxy Witness Channel | Witness recorder: redact before storage, gap detection | ch10-recording-proxy |
| 11 | Finding–Traffic Binding and Versioning | Binding verifier: weaker re-save cannot downgrade verified | ch11-finding-traffic-binding |
| 12 | POE and Verification State Machine | Proof state machine: L0 is not proven, illegal transitions rejected | ch12-poe-verification |
| 13 | Dedicated Retester Agent Session | Independent retest: known secret fields stripped, fresh witness required | ch13-retester-session |
| 14 | Traffic Rewrite and Replay | Replay guard: scope, approval token, credential stripping | ch14-traffic-replay |
| 15 | Dial-Time Target Pinning | Pinning checker: rebinding, SNI mismatch, private-IP redirect | ch15-dial-time-pinning |
| 16 | Layered Command Approval | Deny-by-default approval, every decision audited | ch16-command-approval |
| 17 | Egress Noise Governor | Token bucket, Retry-After, cache-poisoning guard | ch17-egress-governor |
| 18 | Untrusted Tool-Output Boundary | Nonce framing, neutralization, frame-breakout detection | ch18-untrusted-output |
| 19 | Run Budgets and Forced Wrap-Up | Budget enforcer, fail-closed store, wrap-up reserve | ch19-run-budgets |
| 20 | Shared Worker Trace Memory | Parameterized queries, wildcard escaping, redaction, isolation | ch20-trace-memory |
| 21 | Programmatic Asset Enrichment | Enrichment scope gate, ungated-DNS detection | ch21-asset-enrichment |
| 22 | Institutional Lesson Injection | Lesson adoption gate: support is not corroboration | ch22-lesson-injection |
| 23 | Mid-Run Operator Steering | Signed operator steering, planner steering rejected | ch23-operator-steering |
| 24 | Multi-LLM Worker Rotation | Rotation safety: failover never widens scope or budget | ch24-worker-rotation |

Shared primitives live in `artex_defense/` (hash-chained audit log,
deny-by-default scope checker, evidence bundle signing, deny-by-default
policy), and the local web UI lives in `artex_defense/ui/`. Each chapter
folder has a README: what it teaches, the threat and defence, how to run
the code and the UI, what to try, expected results, and what the code
does not do.

Book master index (Google Doc):
https://docs.google.com/document/d/1b_r_XTyXye988UQgpBaPJzgbOzXB0J35w5bjWPY4WNw/edit

## What this does, and what it does not do

What it does: one small, tested defensive example per chapter --
detection, mitigation or verification -- in Python standard library
only, with no network access, deterministic tests, and a local UI that
runs the same code the tests cover. Each module docstring and chapter
README states the threat, the defence and the limits.

What it does not do: it is not a complete security product, it does
not contact real targets (resolvers, fetchers and clocks are injected
fakes), and several stores are in-memory teaching stand-ins whose
docstrings say what a real ledger, database or key store must add.
Review, adapt and test any code in your own environment before
relying on it.

Licence and authorized use: see LICENSE.md. Defensive code only; use on
systems you own or are authorized in writing to protect or test.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.
