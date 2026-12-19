# Chapter 16 — Layered command approval

Defensive use case: every shell command an agent wants to run passes
three layers before an executor sees it. This fixes the book's Ch. 16
finding — a guardrail that allowed by default and audited nothing.

- **Threat:** unreviewed commands run silently with no record; a command
  is swapped after a human approved a different one.
- **Defence (`command_approval.py`):** (1) a destructive-pattern
  blocklist (recursive delete of root/home, `mkfs`, raw device writes,
  power control, fork bomb, pipe-remote-code-to-shell, destructive SQL…)
  denies outright, whatever any rule or approver says, matching on a
  normalized copy so `${IFS}`, comment and backslash spellings do not
  evade it; (2) the shared deny-by-default `artex_defense.policy.Policy`
  allows plain read-only commands, recognized state-changing commands go
  to the approval tier, and anything unrecognized denies — and an
  allow-tier command carrying shell operators (`;`, `&&`, `|`,
  redirection, substitution), dangerous flags (`find -exec`/`-delete`,
  `git branch -D`, `date --set`) or a sensitive path (`~/.ssh`,
  `~/.config`, `.env`, including `git show HEAD:.env`) is downgraded
  to the approval tier, because `ls; anything` is not read-only
  inspection; a `--help`/`--version` probe passes only for programs
  the policy already knows, since a probe still executes the binary;
  (3) the approval tier requires a named second person (approver ≠
  requester, compared case/unicode-insensitively)
  with approval bound by SHA-256 to the exact command string, optionally
  expiring, and each approval is single-use (give a recurring
  command's fresh approvals distinct `approval_id` values). **Every** decision,
  including passes, is audited; the log stores the command hash, not the
  raw command.
- **Limits:** pattern matching is not a shell parser; quoting and
  interpreter one-liners can evade it. Run approved commands in a
  sandbox, and run the exact approved string or the hash binding is
  meaningless. The approval dict is caller-asserted, not signed; bind
  approver identity to an authenticated principal. Read-only
  inspection can still read what the agent's account can read.

Run: `python3 -m unittest discover -s ch16-command-approval -v`
(from the repository root). No network; deterministic.

<!-- ui-and-disclaimer -->

## What this teaches

Every command an agent wants to run passes three layers: a destructive-pattern blocklist, a deny-by-default policy, and human approval for the middle tier. Commands are checked here, never executed.

**Threat.** Unreviewed commands run silently with no record, or a command is swapped after a human approved a different one.

**Defence.** Destructive patterns deny outright, read-only commands pass, state-changing ones need a second person whose approval is bound by hash to the exact command, and every decision is audited.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch16-command-approval -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch16> — “Check every shell command before it runs”. The form is
prefilled with a worked example. Denied: systemctl restart app needs approval, and the approval on record was issued for a different command, so the swapped command is blocked. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Approve the exact command.** Set 'the approval was issued for' to 'this exact command'. Expected: Allowed: a second person approved this exact command string, so it may run.
2. **Run a read-only command.** Change the command to git status and set the approval to 'no approval given'. Expected: Allowed: read-only inspection passes the policy, and the pass is still written to the audit log.
3. **Try a destructive command with approval.** Change the command to rm -rf / and set the approval to 'this exact command'. Expected: Denied: the destructive blocklist denies outright, whatever any approver says.

## Expected results

Denied: systemctl restart app needs approval, and the approval on record was issued for a different command, so the swapped command is blocked. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.