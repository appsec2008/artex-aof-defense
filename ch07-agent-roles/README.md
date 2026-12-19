# Chapter 7 — Agent roles: role capability matrix

Defensive example only: detection, mitigation and verification. Python standard library, deterministic, no network.

## Pattern

Per-role tool allow-list, fail closed. A planner may plan but not execute; an executor may execute and submit but not approve; a reviewer may approve others' work, never its own. Unknown roles and unknown tools are denied — the opposite of a resolver that fails open. An approve/reject check must name both `actor_id` and `work_owner_id`: omitting them used to skip the self-approval rule, so it is now denied. Identity comparison folds case, whitespace and Unicode compatibility forms (`SAM`, ` sam ` and `ｓａｍ` are the same actor as `sam`), and a blank-looking (zero-width-only) actor or owner id is denied. The self-approval rule follows the tool name's meaning: a custom matrix tool called `Approve`, `approve_finding` or `final_approval` is checked the same way as `approve`. Role or tool names that differ only by case/whitespace/Unicode form are rejected at construction.

## Code

roles.py — `RoleMatrix.check(role, tool, actor_id, work_owner_id)` returns a `Decision(allowed, reason)`; `require(...)` raises `PermissionError`. Decisions can be written to the shared `artex_defense.audit.AuditLog`.

## Run

From the repository root:

```sh
python3 -m unittest discover -s ch07-agent-roles -v
```

## Limits

Enforces the matrix it is given; it cannot judge whether the matrix is well designed. The caller must authenticate the actor before asserting a role. The matrix is read-only after construction, so mutating it cannot escalate a role. Denial reasons name the known roles/tools and the next step. Any tool name containing an approve/reject/approval/rejection word is treated as an approval tool, so name read-only tools without those words.

<!-- ui-and-disclaimer -->

## What this teaches

Each agent role has an explicit list of tools it may use: a planner may plan but not execute, an executor may execute and submit but not approve, and a reviewer may approve other agents' work.

**Threat.** A planner executes tools, an executor approves its own work, or an unknown role or tool slips through a check that fails open.

**Defence.** The matrix is deny-by-default: an unknown role, an unknown tool, or a tool outside the role's list is denied with a stated reason, and approving or rejecting your own work is denied whatever your role.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch07-agent-roles -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch07> — “Check whether this agent role may use this tool”. The form is
prefilled with a worked example. Deny: sam is a reviewer and reviewers may approve, but sam owns this work, and nobody may approve their own work. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Approve someone else's work.** Change the work owner from sam to lee. Expected: Allow: a reviewer may approve work owned by another agent.
2. **Let the executor approve.** Change the role to executor and the work owner to lee. Expected: Deny: the executor role is not allowed the approve tool, so the agent that did the work cannot also sign it off.
3. **Invent a powerful role.** Change the role to admin. Expected: Deny: admin is not a known role, and unknown roles are denied -- the check fails closed instead of guessing what admin may do.

## Expected results

Deny: sam is a reviewer and reviewers may approve, but sam owns this work, and nobody may approve their own work. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.